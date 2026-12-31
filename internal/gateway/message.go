package gateway

import (
	"strings"
	"unicode/utf8"
)

// Keep layout separate from routing. No caller-controlled Block Kit, links,
// mentions, channel, thread timestamp or interaction callbacks.
type content struct {
	Text    string     `json:"text"`
	Fields  []string   `json:"fields,omitempty"`
	Context string     `json:"context,omitempty"`
	Table   [][]string `json:"table,omitempty"`
}

type message struct {
	Grant string `json:"grant"`
	content
	Replies []content `json:"replies,omitempty"`
}

func validText(v string, limit int) bool {
	return strings.TrimSpace(v) != "" && utf8.RuneCountInString(v) <= limit
}

func (c content) valid() bool {
	if !validText(c.Text, 3000) || len(c.Fields) > 10 || len(c.Table) > 100 {
		return false
	}
	for _, f := range c.Fields {
		if !validText(f, 2000) {
			return false
		}
	}
	if c.Context != "" && !validText(c.Context, 2000) {
		return false
	}
	if len(c.Table) == 1 {
		return false
	}
	chars := 0
	for _, row := range c.Table {
		if len(row) == 0 || len(row) > 20 || len(row) != len(c.Table[0]) {
			return false
		}
		for _, cell := range row {
			if !validText(cell, 1000) {
				return false
			}
			chars += utf8.RuneCountInString(cell)
		}
	}
	return chars <= 10000
}

func (m message) valid() bool {
	if !m.content.valid() || len(m.Replies) > 15 {
		return false
	}
	for _, reply := range m.Replies {
		if !reply.valid() {
			return false
		}
	}
	return true
}

func (c content) blocks(display string) []any {
	blocks := []any{}
	if display != "" {
		blocks = append(blocks, map[string]any{"type": "header", "text": plain(display)})
	}
	section := map[string]any{"type": "section", "text": plain(c.Text)}
	if len(c.Fields) > 0 {
		fields := make([]map[string]string, 0, len(c.Fields))
		for _, f := range c.Fields {
			fields = append(fields, plain(f))
		}
		section["fields"] = fields
	}
	blocks = append(blocks, section)
	if c.Context != "" {
		blocks = append(blocks, map[string]any{"type": "context", "elements": []any{plain(c.Context)}})
	}
	if len(c.Table) > 0 {
		columns := make([]map[string]any, len(c.Table[0]))
		for i := range columns {
			columns[i] = map[string]any{"align": "right"}
		}
		columns[0] = map[string]any{"align": "left", "is_wrapped": true}
		rows := make([][]map[string]string, len(c.Table))
		for i, row := range c.Table {
			for _, v := range row {
				rows[i] = append(rows[i], map[string]string{"type": "raw_text", "text": v})
			}
		}
		blocks = append(blocks, map[string]any{"type": "table", "rows": rows, "column_settings": columns})
	}
	return blocks
}
