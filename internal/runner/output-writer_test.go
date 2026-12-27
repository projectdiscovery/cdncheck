package runner

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type errorWriter struct {
	err error
}

func (w errorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type closeErrorWriter struct {
	err error
}

type countingErrorWriter struct {
	calls int
	err   error
}

func (w *countingErrorWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, w.err
}

func (w closeErrorWriter) Write(data []byte) (int, error) {
	return len(data), nil
}

func (w closeErrorWriter) Close() error {
	return w.err
}

func TestRunReturnsWriteError(t *testing.T) {
	runner := NewRunner(&Options{Inputs: []string{"192.0.2.1"}, Threads: 1, Exclude: true})
	require.NoError(t, runner.SetWriter(errorWriter{err: errors.New("write failed")}))

	err := runner.Run()
	require.ErrorContains(t, err, "write failed")
}

func TestRunReturnsCloseError(t *testing.T) {
	runner := NewRunner(&Options{Inputs: []string{"192.0.2.1"}, Threads: 1})
	require.NoError(t, runner.SetWriter(closeErrorWriter{err: errors.New("close failed")}))

	err := runner.Run()
	require.ErrorContains(t, err, "close failed")
}

func TestOutputWriterStopsAfterFirstError(t *testing.T) {
	writer := &countingErrorWriter{err: errors.New("write failed")}
	output, err := NewOutputWriter()
	require.NoError(t, err)
	output.AddWriters(writer)

	output.Write([]byte("first"))
	output.Write([]byte("second"))
	output.WriteString("third")
	output.WriteJSON(Output{Input: "fourth"})

	require.Equal(t, 1, writer.calls)
	require.ErrorContains(t, output.Err(), "write failed")
}
