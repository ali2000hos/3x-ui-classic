package service

import (
	"bufio"
	"io"
)

// eachLine calls fn for every line, dropping those longer than the buffer:
// one oversized line must not hide the rest of a log.
func eachLine(r io.Reader, fn func(string)) error {
	reader := bufio.NewReaderSize(r, 64*1024)
	tooLong := false
	for {
		line, isPrefix, err := reader.ReadLine()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !isPrefix && !tooLong {
			fn(string(line))
		}
		tooLong = isPrefix
	}
}
