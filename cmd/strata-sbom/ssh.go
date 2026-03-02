package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshDial establishes an SSH connection to host:22 using the given PEM-encoded
// private key. The dial timeout is 10 seconds.
func sshDial(privateKeyPEM, user, host string) (*ssh.Client, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privateKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("ssh: parse private key: %w", err)
	}

	config := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	}

	client, err := ssh.Dial("tcp", net.JoinHostPort(host, "22"), config)
	if err != nil {
		return nil, fmt.Errorf("ssh: dial %s: %w", host, err)
	}
	return client, nil
}

// sshRun executes a command on the remote host and returns stdout and stderr.
func sshRun(client *ssh.Client, command string) (stdout, stderr string, err error) {
	session, err := client.NewSession()
	if err != nil {
		return "", "", fmt.Errorf("ssh: new session: %w", err)
	}
	defer session.Close()

	var stdoutBuf, stderrBuf strings.Builder
	session.Stdout = &stdoutBuf
	session.Stderr = &stderrBuf

	err = session.Run(command)
	return stdoutBuf.String(), stderrBuf.String(), err
}

// scpUpload copies data to remotePath on the remote host via SCP protocol.
func scpUpload(client *ssh.Client, data []byte, remotePath string) error {
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("scp upload: new session: %w", err)
	}
	defer session.Close()

	// Extract filename from remote path.
	parts := strings.Split(remotePath, "/")
	filename := parts[len(parts)-1]
	dir := strings.Join(parts[:len(parts)-1], "/")
	if dir == "" {
		dir = "."
	}

	go func() {
		w, _ := session.StdinPipe()
		defer w.Close()
		fmt.Fprintf(w, "C0644 %d %s\n", len(data), filename)
		w.Write(data)
		fmt.Fprint(w, "\x00")
	}()

	output, err := session.CombinedOutput(fmt.Sprintf("scp -t %s", remotePath))
	if err != nil {
		return fmt.Errorf("scp upload to %s: %s: %w", remotePath, string(output), err)
	}
	return nil
}

// scpDownload retrieves a file from remotePath on the remote host via SCP.
func scpDownload(client *ssh.Client, remotePath string) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("scp download: new session: %w", err)
	}
	defer session.Close()

	go func() {
		w, _ := session.StdinPipe()
		defer w.Close()
		// Acknowledge the file header and data.
		fmt.Fprint(w, "\x00") // ready for header
		fmt.Fprint(w, "\x00") // ready for data
		fmt.Fprint(w, "\x00") // final ack
	}()

	output, err := session.Output(fmt.Sprintf("scp -f %s", remotePath))
	if err != nil {
		return nil, fmt.Errorf("scp download from %s: %w", remotePath, err)
	}

	// Parse SCP protocol output: "C<mode> <size> <filename>\n<data>\x00"
	// Find the newline after the header.
	idx := 0
	for idx < len(output) && output[idx] != '\n' {
		idx++
	}
	if idx >= len(output) {
		return nil, fmt.Errorf("scp download: invalid protocol response")
	}
	return output[idx+1:], nil
}

// detectPublicIP discovers the caller's public IP address by querying external
// services. Returns the IP as a string (e.g. "203.0.113.5").
func detectPublicIP() (string, error) {
	urls := []string{
		"https://checkip.amazonaws.com",
		"https://api.ipify.org",
	}

	httpClient := &http.Client{Timeout: 5 * time.Second}

	for _, url := range urls {
		resp, err := httpClient.Get(url)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip, nil
		}
	}

	return "", fmt.Errorf("detectPublicIP: could not determine public IP from any source")
}
