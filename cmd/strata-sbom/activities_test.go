package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.temporal.io/sdk/temporal"
)

func TestSbomS3Key(t *testing.T) {
	assert.Equal(t, "eks-sboms/ami-0abc123/sbom.json", sbomS3Key("ami-0abc123"))
}

func TestClassifyEC2Error_NonRetryable(t *testing.T) {
	err := classifyEC2Error(fmt.Errorf("InvalidAMIID.NotFound: ami-xxx"), "LaunchInstance")
	var appErr *temporal.ApplicationError
	assert.True(t, errors.As(err, &appErr))
	assert.True(t, appErr.NonRetryable())
}

func TestClassifyEC2Error_Retryable(t *testing.T) {
	err := classifyEC2Error(fmt.Errorf("RequestLimitExceeded"), "LaunchInstance")
	var appErr *temporal.ApplicationError
	assert.False(t, errors.As(err, &appErr))
}
