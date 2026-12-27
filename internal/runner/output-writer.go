package runner

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sync"
)

// colorCodes matches the SGR escape sequences aurora adds for colored output.
var colorCodes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// plainWriter drops color codes from everything written to the wrapped
// writer, so an output file holds plain text even when stdout is colored.
type plainWriter struct {
	io.WriteCloser
}

func (w plainWriter) Write(data []byte) (int, error) {
	if _, err := w.WriteCloser.Write(colorCodes.ReplaceAll(data, nil)); err != nil {
		return 0, err
	}
	return len(data), nil
}

type OutputWriter struct {
	writers    []io.Writer
	writerErrs []error
	err        error
	sync.RWMutex
}

func NewOutputWriter() (*OutputWriter, error) {
	return &OutputWriter{}, nil
}

func (o *OutputWriter) AddWriters(writers ...io.Writer) {
	o.writers = append(o.writers, writers...)
	o.writerErrs = append(o.writerErrs, make([]error, len(writers))...)
}

func (o *OutputWriter) Write(data []byte) {
	o.Lock()
	defer o.Unlock()
	for i, writer := range o.writers {
		if o.writerErrs[i] != nil {
			continue
		}
		if _, err := writer.Write(data); err != nil {
			o.writerErrs[i] = err
			o.setError(err)
			continue
		}
		if _, err := writer.Write([]byte("\n")); err != nil {
			o.writerErrs[i] = err
			o.setError(err)
		}
	}
}

func (o *OutputWriter) allFailed() bool {
	o.RLock()
	defer o.RUnlock()
	for _, err := range o.writerErrs {
		if err == nil {
			return false
		}
	}
	return len(o.writerErrs) > 0
}

func (o *OutputWriter) WriteString(data string) {
	if o.allFailed() {
		return
	}
	o.Write([]byte(data))
}
func (o *OutputWriter) WriteJSON(data Output) {
	if o.allFailed() {
		return
	}
	jsonData, err := json.Marshal(data)
	if err != nil {
		o.Lock()
		o.setError(fmt.Errorf("could not marshal output: %w", err))
		o.Unlock()
		return
	}
	o.Write(jsonData)
}

func (o *OutputWriter) setError(err error) {
	if err != nil && o.err == nil {
		o.err = err
	}
}

// Err returns the first error encountered writing or closing outputs.
func (o *OutputWriter) Err() error {
	o.RLock()
	defer o.RUnlock()
	return o.err
}

func (o *OutputWriter) Close() error {
	o.Lock()
	defer o.Unlock()
	for _, writer := range o.writers {
		if wr, ok := writer.(io.Closer); ok {
			o.setError(wr.Close())
		}
	}
	return o.err
}
