package runner

import (
	"encoding/json"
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
	writers []io.Writer
	sync.RWMutex
}

func NewOutputWriter() (*OutputWriter, error) {
	return &OutputWriter{}, nil
}

func (o *OutputWriter) AddWriters(writers ...io.Writer) {
	o.writers = append(o.writers, writers...)
}

func (o *OutputWriter) Write(data []byte) {
	o.Lock()
	defer o.Unlock()
	for _, writer := range o.writers {
		_, _ = writer.Write(data)
		_, _ = writer.Write([]byte("\n"))
	}
}

func (o *OutputWriter) WriteString(data string) {
	o.Write([]byte(data))
}
func (o *OutputWriter) WriteJSON(data Output) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		return
	}
	o.Write(jsonData)
}

func (o *OutputWriter) Close() {
	for _, writer := range o.writers {
		if wr, ok := writer.(io.Closer); ok {
			_ = wr.Close()
		}
	}
}
