package runner

import (
	"errors"
	"strings"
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

type failingAfterWriter struct {
	calls  int
	failAt int
	err    error
}

func (w *failingAfterWriter) Write(data []byte) (int, error) {
	w.calls++
	if w.calls == w.failAt {
		return 0, w.err
	}
	return len(data), nil
}

type newlineErrorWriter struct {
	calls int
	err   error
}

func (w *newlineErrorWriter) Write(data []byte) (int, error) {
	w.calls++
	if w.calls == 2 {
		return 0, w.err
	}
	return len(data), nil
}

type trackingCloseWriter struct {
	closed bool
}

func (w *trackingCloseWriter) Write(data []byte) (int, error) {
	return len(data), nil
}

func (w *trackingCloseWriter) Close() error {
	w.closed = true
	return nil
}

type writeCloseErrorWriter struct {
	writeErr error
	closeErr error
}

func (w writeCloseErrorWriter) Write([]byte) (int, error) {
	return 0, w.writeErr
}

func (w writeCloseErrorWriter) Close() error {
	return w.closeErr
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

func TestOutputWriterContinuesToHealthyWriter(t *testing.T) {
	output, err := NewOutputWriter()
	require.NoError(t, err)
	failing := &countingErrorWriter{err: errors.New("write failed")}
	healthy := &strings.Builder{}
	output.AddWriters(failing, healthy)

	output.WriteString("first")
	output.WriteString("second")
	output.WriteJSON(Output{Input: "third"})

	require.Equal(t, 1, failing.calls)
	require.True(t, strings.HasPrefix(healthy.String(), "first\nsecond\n"))
	require.Contains(t, healthy.String(), `"input":"third"`)
	require.ErrorContains(t, output.Err(), "write failed")
}

func TestOutputWriterSkipsFailedWriterMidRun(t *testing.T) {
	output, err := NewOutputWriter()
	require.NoError(t, err)
	healthy := &strings.Builder{}
	failing := &failingAfterWriter{failAt: 3, err: errors.New("write failed")}
	output.AddWriters(healthy, failing)

	output.WriteString("one")
	output.WriteString("two")
	output.WriteString("three")

	require.Equal(t, 3, failing.calls)
	require.Equal(t, "one\ntwo\nthree\n", healthy.String())
	require.ErrorContains(t, output.Err(), "write failed")
}

func TestOutputWriterStopsWriterAfterNewlineError(t *testing.T) {
	output, err := NewOutputWriter()
	require.NoError(t, err)
	writer := &newlineErrorWriter{err: errors.New("newline failed")}
	healthy := &strings.Builder{}
	output.AddWriters(writer, healthy)

	output.WriteString("first")
	output.WriteString("second")

	require.Equal(t, 2, writer.calls)
	require.Equal(t, "first\nsecond\n", healthy.String())
	require.ErrorContains(t, output.Err(), "newline failed")
}

func TestOutputWriterClosesEveryWriterAfterCloseError(t *testing.T) {
	output, err := NewOutputWriter()
	require.NoError(t, err)
	tracking := &trackingCloseWriter{}
	output.AddWriters(closeErrorWriter{err: errors.New("close failed")}, tracking)

	require.ErrorContains(t, output.Close(), "close failed")
	require.True(t, tracking.closed)
}

func TestRunKeepsWriteErrorOverCloseError(t *testing.T) {
	runner := NewRunner(&Options{Inputs: []string{"192.0.2.1"}, Threads: 1, Exclude: true})
	require.NoError(t, runner.SetWriter(writeCloseErrorWriter{
		writeErr: errors.New("write failed"),
		closeErr: errors.New("close failed"),
	}))

	err := runner.Run()
	require.ErrorContains(t, err, "write failed")
	require.NotContains(t, err.Error(), "close failed")
}
