package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Schema is a compiled JSON Schema used to validate structured model output (design §8.3).
//
// Only a deliberately small subset of JSON Schema is supported. A schema that uses any other
// keyword is rejected at compile time: silently ignoring a constraint would let invalid model
// output pass, which is the failure this type exists to prevent.
//
// Supported keywords: type, properties, required, additionalProperties, items, enum, const,
// minItems, maxItems, minLength, maxLength, minimum, maximum, pattern. The annotations title,
// description and $schema are accepted and ignored.
type Schema struct {
	raw  json.RawMessage
	root *node
}

type node struct {
	types      []string
	properties map[string]*node
	required   []string
	additional *node // nil = not specified
	noExtra    bool  // additionalProperties: false
	items      *node
	enum       []any
	hasConst   bool
	constVal   any
	minItems   *int
	maxItems   *int
	minLength  *int
	maxLength  *int
	minimum    *float64
	maximum    *float64
	pattern    *regexp.Regexp
}

var jsonTypes = []string{"object", "array", "string", "number", "integer", "boolean", "null"}

// CompileSchema parses and checks a JSON Schema document.
func CompileSchema(raw []byte) (*Schema, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("schema is not valid JSON: %w", err)
	}
	root, err := compileNode(doc, "$")
	if err != nil {
		return nil, err
	}
	return &Schema{raw: slices.Clone(raw), root: root}, nil
}

// MustCompileSchema is CompileSchema for schemas that are constants of this program.
func MustCompileSchema(raw string) *Schema {
	s, err := CompileSchema([]byte(raw))
	if err != nil {
		panic("llm: invalid built-in schema: " + err.Error())
	}
	return s
}

// JSON returns the schema document, for inclusion in prompts and requests.
func (s *Schema) JSON() json.RawMessage { return slices.Clone(s.raw) }

func asInt(v any, path, key string) (*int, error) {
	f, ok := v.(float64)
	if !ok || f < 0 || f != math.Trunc(f) {
		return nil, fmt.Errorf("%s: %s must be a non-negative integer", path, key)
	}
	n := int(f)
	return &n, nil
}

func compileNode(doc any, path string) (*node, error) {
	obj, ok := doc.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: schema must be an object", path)
	}
	n := &node{}
	for key, val := range obj {
		var err error
		switch key {
		case "title", "description", "$schema":
		case "type":
			switch t := val.(type) {
			case string:
				n.types = []string{t}
			case []any:
				for _, x := range t {
					s, ok := x.(string)
					if !ok {
						return nil, fmt.Errorf("%s: type entries must be strings", path)
					}
					n.types = append(n.types, s)
				}
			default:
				return nil, fmt.Errorf("%s: type must be a string or an array of strings", path)
			}
			for _, t := range n.types {
				if !slices.Contains(jsonTypes, t) {
					return nil, fmt.Errorf("%s: unknown type %q", path, t)
				}
			}
		case "properties":
			props, ok := val.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: properties must be an object", path)
			}
			n.properties = map[string]*node{}
			for name, sub := range props {
				if n.properties[name], err = compileNode(sub, path+"."+name); err != nil {
					return nil, err
				}
			}
		case "required":
			list, ok := val.([]any)
			if !ok {
				return nil, fmt.Errorf("%s: required must be an array", path)
			}
			for _, x := range list {
				s, ok := x.(string)
				if !ok {
					return nil, fmt.Errorf("%s: required entries must be strings", path)
				}
				n.required = append(n.required, s)
			}
		case "additionalProperties":
			switch t := val.(type) {
			case bool:
				n.noExtra = !t
			default:
				if n.additional, err = compileNode(val, path+".*"); err != nil {
					return nil, err
				}
			}
		case "items":
			if n.items, err = compileNode(val, path+"[]"); err != nil {
				return nil, err
			}
		case "enum":
			list, ok := val.([]any)
			if !ok || len(list) == 0 {
				return nil, fmt.Errorf("%s: enum must be a non-empty array", path)
			}
			n.enum = list
		case "const":
			n.hasConst, n.constVal = true, val
		case "minItems":
			n.minItems, err = asInt(val, path, key)
		case "maxItems":
			n.maxItems, err = asInt(val, path, key)
		case "minLength":
			n.minLength, err = asInt(val, path, key)
		case "maxLength":
			n.maxLength, err = asInt(val, path, key)
		case "minimum", "maximum":
			f, ok := val.(float64)
			if !ok {
				return nil, fmt.Errorf("%s: %s must be a number", path, key)
			}
			if key == "minimum" {
				n.minimum = &f
			} else {
				n.maximum = &f
			}
		case "pattern":
			p, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("%s: pattern must be a string", path)
			}
			if n.pattern, err = regexp.Compile(p); err != nil {
				return nil, fmt.Errorf("%s: invalid pattern: %w", path, err)
			}
		default:
			return nil, fmt.Errorf("%s: unsupported schema keyword %q", path, key)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, r := range n.required {
		if n.properties != nil {
			if _, ok := n.properties[r]; !ok && n.noExtra {
				return nil, fmt.Errorf("%s: required property %q is not declared", path, r)
			}
		}
	}
	return n, nil
}

func typeOf(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		if t == math.Trunc(t) && !math.IsInf(t, 0) {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeMatches(want []string, v any) bool {
	got := typeOf(v)
	for _, w := range want {
		if w == got || (w == "number" && got == "integer") {
			return true
		}
	}
	return false
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// maxViolations bounds the error list so a hostile or broken response cannot produce an unbounded
// repair prompt.
const maxViolations = 20

// Validate checks a decoded JSON value and returns nil or an error listing the violations.
func (s *Schema) Validate(value any) error {
	var errs []string
	s.root.validate(value, "$", &errs)
	if len(errs) == 0 {
		return nil
	}
	sort.Strings(errs)
	return errors.New(strings.Join(errs, "; "))
}

func (n *node) validate(v any, path string, errs *[]string) {
	if len(*errs) >= maxViolations {
		return
	}
	add := func(format string, a ...any) {
		if len(*errs) < maxViolations {
			*errs = append(*errs, path+": "+fmt.Sprintf(format, a...))
		}
	}
	if len(n.types) > 0 && !typeMatches(n.types, v) {
		add("expected %s, got %s", strings.Join(n.types, " or "), typeOf(v))
		return
	}
	if n.hasConst && !jsonEqual(n.constVal, v) {
		add("must equal the constant value")
	}
	if n.enum != nil && !slices.ContainsFunc(n.enum, func(e any) bool { return jsonEqual(e, v) }) {
		add("value is not one of the allowed values")
	}
	switch t := v.(type) {
	case string:
		length := utf8.RuneCountInString(t)
		if n.minLength != nil && length < *n.minLength {
			add("string is shorter than %d", *n.minLength)
		}
		if n.maxLength != nil && length > *n.maxLength {
			add("string is longer than %d", *n.maxLength)
		}
		if n.pattern != nil && !n.pattern.MatchString(t) {
			add("string does not match the required pattern")
		}
	case float64:
		if n.minimum != nil && t < *n.minimum {
			add("number is below %v", *n.minimum)
		}
		if n.maximum != nil && t > *n.maximum {
			add("number is above %v", *n.maximum)
		}
	case []any:
		if n.minItems != nil && len(t) < *n.minItems {
			add("array has fewer than %d items", *n.minItems)
		}
		if n.maxItems != nil && len(t) > *n.maxItems {
			add("array has more than %d items", *n.maxItems)
		}
		if n.items != nil {
			for i, item := range t {
				n.items.validate(item, fmt.Sprintf("%s[%d]", path, i), errs)
			}
		}
	case map[string]any:
		for _, r := range n.required {
			if _, ok := t[r]; !ok {
				add("missing required property %q", r)
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub, declared := n.properties[k]
			switch {
			case declared:
				sub.validate(t[k], path+"."+k, errs)
			case n.noExtra:
				// The property name comes from model output: quote it, never interpret it.
				add("unexpected property %q", k)
			case n.additional != nil:
				n.additional.validate(t[k], path+"."+k, errs)
			}
		}
	}
}
