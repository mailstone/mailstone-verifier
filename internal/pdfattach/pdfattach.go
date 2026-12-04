// Package pdfattach reads the files attached to a PDF document (its
// "embedded files", listed by PDF viewers in their attachments pane).
//
// A MailStone proof dossier carries its verification data twice: printed in
// an annex, for the eye and for paper, and attached as a file, for the
// machine. The attached file is read byte for byte, where text taken back
// from a page goes through fonts and layout.
package pdfattach

import (
	"bytes"
	"fmt"
	"io"

	"github.com/digitorus/pdf"
)

// File is one attached file.
type File struct {
	Name string
	Data []byte
}

// maxSize bounds what is read from one attachment: the data block of a proof
// is a few hundred kilobytes at most.
const maxSize = 16 << 20

// Read lists the files attached to a PDF. A PDF without attachments yields
// an empty list and no error.
func Read(data []byte) (files []File, err error) {
	// The parser panics on some malformed files; a file that cannot be read
	// has no attachment we can use.
	defer func() {
		if r := recover(); r != nil {
			files, err = nil, fmt.Errorf("malformed PDF: %v", r)
		}
	}()
	rdr, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	tree := rdr.Trailer().Key("Root").Key("Names").Key("EmbeddedFiles")
	seen := map[string]bool{}
	walk(tree, 0, func(name string, spec pdf.Value) {
		stream := spec.Key("EF").Key("F")
		if stream.Kind() != pdf.Stream {
			stream = spec.Key("EF").Key("UF")
		}
		if stream.Kind() != pdf.Stream {
			return
		}
		if n := spec.Key("UF").Text(); n != "" {
			name = n
		} else if n := spec.Key("F").Text(); n != "" {
			name = n
		}
		if seen[name] {
			return
		}
		seen[name] = true
		body, rerr := io.ReadAll(io.LimitReader(stream.Reader(), maxSize+1))
		if rerr != nil || len(body) > maxSize {
			return
		}
		files = append(files, File{Name: name, Data: body})
	})
	return files, nil
}

// Find returns the attached file called name, or nil.
func Find(data []byte, name string) ([]byte, error) {
	files, err := Read(data)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Name == name {
			return f.Data, nil
		}
	}
	return nil, nil
}

// walk visits a name tree: a node holds either /Names, a flat array of
// name, value pairs, or /Kids, an array of nodes.
func walk(node pdf.Value, depth int, visit func(name string, value pdf.Value)) {
	if depth > 16 || node.Kind() != pdf.Dict {
		return
	}
	names := node.Key("Names")
	for i := 0; i+1 < names.Len(); i += 2 {
		visit(names.Index(i).Text(), names.Index(i+1))
	}
	kids := node.Key("Kids")
	for i := 0; i < kids.Len(); i++ {
		walk(kids.Index(i), depth+1, visit)
	}
}
