package redu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Files in a sandbox: GET and PUT /v1/sandboxes/{id}/files?path=. They need the redu API version that adds
// them; an API from before answers 404 not_found.

// FileReadMaxBytes is the most one file read answers with: 8 MiB. A longer file is read in ranges.
const FileReadMaxBytes = 8 << 20

// FileWriteMaxBytes is the largest file WriteFile sends: 12 MiB less 64 KiB (12517376 bytes), as the API takes
// it.
const FileWriteMaxBytes = 12<<20 - 64<<10

// FileReadOptions are the options of ReadFileRanges and ReadLargeFile. A nil *FileReadOptions is the defaults.
type FileReadOptions struct {
	// Offset is where to start. Default 0.
	Offset int64
	// ChunkBytes is how many bytes to ask for in each part. 0, or more than FileReadMaxBytes: FileReadMaxBytes.
	ChunkBytes int64
}

// WriteFileOptions are the options of WriteFile. A nil *WriteFileOptions is the defaults.
type WriteFileOptions struct {
	// Mode is its permission bits, 3 or 4 octal digits ("644", "0755"). Empty: the sandbox's own.
	Mode string
}

var (
	modeRe         = regexp.MustCompile(`^[0-7]{3,4}$`)
	contentRangeRe = regexp.MustCompile(`(?i)^bytes\s+(\d+)-(\d+)/(\d+|\*)$`)
)

// filePath is a path in the sandbox, as the files routes take it: absolute, at most 4096 characters, no NUL.
func filePath(path string) (string, error) {
	switch {
	case !strings.HasPrefix(path, "/"):
		return "", errors.New("redu: path must be an absolute path, starting with /")
	case len(path) > 4096:
		return "", errors.New("redu: path must be at most 4096 characters")
	case strings.ContainsRune(path, 0):
		return "", errors.New("redu: path must not contain a NUL character")
	}
	return url.QueryEscape(path), nil
}

func (s *SandboxService) fileRoute(id, path string) (string, error) {
	pid, err := seg(id, "id")
	if err != nil {
		return "", err
	}
	p, err := filePath(path)
	if err != nil {
		return "", err
	}
	return "/v1/sandboxes/" + pid + "/files?path=" + p, nil
}

func fileReadUnexpected(a *answer, route string) *Error {
	return &Error{
		Status: a.status, Code: CodeUnexpectedAnswer, Method: http.MethodGet, Path: route,
		Message: fmt.Sprintf("redu answered HTTP %d to the file's read, which this client does not recognise.", a.status),
	}
}

// ReadFile sends GET /v1/sandboxes/{id}/files?path=: a whole file of at most 8 MiB. A longer one is 413
// file_too_large (its message says the size): read it with ReadLargeFile, ReadFileRanges or ReadFileRange. 404
// file_not_found when the sandbox has no such file. Not sent again by the client on a lost answer.
func (s *SandboxService) ReadFile(ctx context.Context, id, path string) ([]byte, error) {
	route, err := s.fileRoute(id, path)
	if err != nil {
		return nil, err
	}
	a, err := s.t.send(ctx, http.MethodGet, route, payload{rawAnswer: true}, nil)
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusOK || a.status == http.StatusPartialContent {
		return a.body, nil
	}
	return nil, fileReadUnexpected(a, route)
}

// ReadFileRange sends GET /v1/sandboxes/{id}/files?path= with a Range: length bytes from offset (to the end
// when length is 0), at most 8 MiB per answer: a longer range is answered with its first 8 MiB, so read Next
// to see where the part ended. 416 range_not_satisfiable when offset is at or past the end of the file.
func (s *SandboxService) ReadFileRange(ctx context.Context, id, path string, offset, length int64) (*FileRange, error) {
	route, err := s.fileRoute(id, path)
	if err != nil {
		return nil, err
	}
	if offset < 0 || length < 0 {
		return nil, errors.New("redu: offset and length cannot be negative")
	}
	rng := "bytes=" + strconv.FormatInt(offset, 10) + "-"
	if length > 0 {
		rng += strconv.FormatInt(offset+length-1, 10)
	}
	a, err := s.t.send(ctx, http.MethodGet, route, payload{rawAnswer: true}, map[string]string{"Range": rng})
	if err != nil {
		return nil, err
	}
	switch a.status {
	case http.StatusOK:
		n := int64(len(a.body))
		return &FileRange{Data: a.body, Offset: 0, Next: n, Size: n}, nil
	case http.StatusPartialContent:
		first, size := offset, int64(-1)
		if m := contentRangeRe.FindStringSubmatch(strings.TrimSpace(a.header.Get("Content-Range"))); m != nil {
			first, _ = strconv.ParseInt(m[1], 10, 64)
			if m[3] != "*" {
				size, _ = strconv.ParseInt(m[3], 10, 64)
			}
		}
		return &FileRange{Data: a.body, Offset: first, Next: first + int64(len(a.body)), Size: size}, nil
	}
	return nil, fileReadUnexpected(a, route)
}

// ReadFileRanges reads a file of any size part by part (at most ChunkBytes, 8 MiB, per request) from Offset,
// and hands each part to fn as it comes, so a large file never has to be held whole. It ends at the end of the
// file (its size, an empty part, or a 416 past the end), or with fn's error. An empty file calls fn never.
func (s *SandboxService) ReadFileRanges(ctx context.Context, id, path string, opts *FileReadOptions, fn func(*FileRange) error) error {
	var o FileReadOptions
	if opts != nil {
		o = *opts
	}
	if o.Offset < 0 || o.ChunkBytes < 0 {
		return errors.New("redu: Offset and ChunkBytes cannot be negative")
	}
	if o.ChunkBytes == 0 || o.ChunkBytes > FileReadMaxBytes {
		o.ChunkBytes = FileReadMaxBytes
	}
	offset := o.Offset
	for {
		part, err := s.ReadFileRange(ctx, id, path, offset, o.ChunkBytes)
		if err != nil {
			// The range starts at or after the end of the file: it has been read to its end.
			if e, ok := AsError(err); ok && e.Status == http.StatusRequestedRangeNotSatisfiable {
				return nil
			}
			return err
		}
		if len(part.Data) == 0 {
			return nil
		}
		if err := fn(part); err != nil {
			return err
		}
		if part.Next <= offset || (part.Size >= 0 && part.Next >= part.Size) {
			return nil
		}
		offset = part.Next
	}
}

// ReadLargeFile reads a file of any size in ranges (ReadFileRanges) and writes it to w, returning how many
// bytes it wrote.
func (s *SandboxService) ReadLargeFile(ctx context.Context, id, path string, w io.Writer, opts *FileReadOptions) (int64, error) {
	var n int64
	err := s.ReadFileRanges(ctx, id, path, opts, func(p *FileRange) error {
		k, err := w.Write(p.Data)
		n += int64(k)
		return err
	})
	return n, err
}

// WriteFile sends PUT /v1/sandboxes/{id}/files?path=: data written to path, replacing a file that is there and
// creating missing parent folders; opts.Mode sets its permission bits. At most FileWriteMaxBytes (12517376): a
// larger file is refused before anything is sent. Not sent again by the client on a lost answer (writing the
// same bytes again is safe).
func (s *SandboxService) WriteFile(ctx context.Context, id, path string, data []byte, opts *WriteFileOptions) (*WrittenFile, error) {
	route, err := s.fileRoute(id, path)
	if err != nil {
		return nil, err
	}
	if len(data) > FileWriteMaxBytes {
		return nil, fmt.Errorf("redu: a file written to a sandbox is at most %d bytes; this one is %d", FileWriteMaxBytes, len(data))
	}
	if opts != nil && opts.Mode != "" {
		if !modeRe.MatchString(opts.Mode) {
			return nil, errors.New(`redu: Mode must be 3 or 4 octal digits, such as "644" or "0755"`)
		}
		route += "&mode=" + opts.Mode
	}
	if data == nil {
		data = []byte{}
	}
	a, err := s.t.send(ctx, http.MethodPut, route, payload{data: data, contentType: "application/octet-stream"}, nil)
	if err != nil {
		return nil, err
	}
	if a.status == http.StatusOK {
		if m := object(a.body); m != nil && m["bytes"] != nil {
			var w WrittenFile
			if json.Unmarshal(a.body, &w) == nil {
				return &w, nil
			}
		}
	}
	return nil, unexpected(a, http.MethodPut, route, "the file's write")
}
