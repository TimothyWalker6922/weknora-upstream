package workspacedto

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// The old scheme occurs in generated assistant replies. Project only a
// resource token in ordinary Markdown text or an inline link destination.
// Don't search the serialized message, user input, code, or tool output.
var legacyResource = regexp.MustCompile(`(?i)weknora://(?:kb|doc|chunk)/[a-z0-9][a-z0-9_-]*`)

func referenceView(body string) string {
	if !strings.Contains(body, "://") || !legacyResource.MatchString(body) {
		return body
	}
	source := []byte(body)
	root := goldmark.DefaultParser().Parse(text.NewReader(source))
	var out strings.Builder
	cursor := 0
	replace := func(start int) {
		if start < cursor {
			return
		}
		out.Write(source[cursor:start])
		out.WriteString("native://")
		cursor = start + len("weknora://")
	}
	rawDepth := 0
	ast.Walk(root, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := node.(type) {
		case *ast.CodeSpan, *ast.CodeBlock, *ast.FencedCodeBlock, *ast.HTMLBlock, *ast.Image, *ast.AutoLink:
			return ast.WalkSkipChildren, nil
		case *ast.RawHTML:
			tag := strings.ToLower(string(n.Text(source)))
			if strings.HasPrefix(tag, "<code") || strings.HasPrefix(tag, "<pre") || strings.HasPrefix(tag, "<a ") {
				rawDepth++
			}
			if (tag == "</code>" || tag == "</pre>" || tag == "</a>") && rawDepth > 0 {
				rawDepth--
			}
		case *ast.Link:
			if rawDepth != 0 {
				return ast.WalkSkipChildren, nil
			}
			target := legacyResource.FindIndex(n.Destination)
			last, ok := n.LastChild().(*ast.Text)
			if ok && target != nil && target[0] == 0 && target[1] == len(n.Destination) {
				pos := last.Segment.Stop
				if bytes.HasPrefix(source[pos:], []byte("]("+string(n.Destination)+")")) {
					replace(pos + 2)
				}
			}
			return ast.WalkSkipChildren, nil
		case *ast.Text:
			if rawDepth != 0 {
				return ast.WalkContinue, nil
			}
			for _, m := range legacyResource.FindAllIndex(n.Segment.Value(source), -1) {
				start, end := n.Segment.Start+m[0], n.Segment.Start+m[1]
				if start > 0 && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=?#&@", rune(source[start-1])) {
					continue
				}
				if end < len(source) && strings.ContainsRune("/?#%&=", rune(source[end])) {
					continue
				}
				replace(start)
			}
		}
		return ast.WalkContinue, nil
	})
	if cursor == 0 {
		return body
	}
	out.Write(source[cursor:])
	return out.String()
}
