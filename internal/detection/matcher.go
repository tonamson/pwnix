package detection

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Match records that one rule fired on one telemetry event.
type Match struct {
	RuleID      string            `json:"rule_id"`
	TechniqueID string            `json:"technique_id"`
	EventIndex  int               `json:"event_index"`
	Fields      map[string]string `json:"fields"`
}

// Matcher evaluates bounded Sigma rules against normalized telemetry events.
// It supports the selection modifiers contains|startswith|endswith|re|all|exists
// and the condition operators and|or|not, parentheses, and the quantifiers
// `1 of ...`/`all of ...` over `them` or a `name*` prefix. Anything outside
// that grammar yields ErrUnsupportedSigma so the rule is skipped, never
// silently mismatched.
type Matcher struct {
	// MaxEvents caps how many events one Match call will scan (0 = default).
	MaxEvents int
}

const (
	defaultMaxMatchEvents = 200_000
	maxConditionTokens    = 256
	maxSelections         = 128
	maxRegexLen           = 1024
)

// Match returns every (rule, event) hit. It returns ErrUnsupportedSigma when the
// rule uses a feature the bounded matcher cannot evaluate, and ErrInvalidSigma
// when the rule's detection block is structurally unusable.
func (m *Matcher) Match(rule Rule, events []Event) ([]Match, error) {
	if err := Supported(rule); err != nil {
		return nil, err
	}
	techniques, err := AttackTechniqueIDs(rule)
	if err != nil {
		return nil, err
	}
	primaryTech := ""
	if len(techniques) > 0 {
		primaryTech = techniques[0]
	}

	selections := map[string]any{}
	for k, v := range rule.Detection {
		if k == "condition" {
			continue
		}
		selections[k] = v
	}
	if len(selections) == 0 {
		return nil, fmt.Errorf("%w: rule has no selections", ErrInvalidSigma)
	}
	if len(selections) > maxSelections {
		return nil, fmt.Errorf("%w: %d selections exceeds max %d", ErrUnsupportedSigma, len(selections), maxSelections)
	}

	condStr, ok := rule.Detection["condition"].(string)
	if !ok || strings.TrimSpace(condStr) == "" {
		return nil, fmt.Errorf("%w: missing or non-scalar condition", ErrInvalidSigma)
	}
	tokens, err := tokenizeCondition(condStr)
	if err != nil {
		return nil, err
	}
	p := &condParser{tokens: tokens, selections: selections}
	node, err := p.parse()
	if err != nil {
		return nil, err
	}

	maxEvents := m.MaxEvents
	if maxEvents <= 0 {
		maxEvents = defaultMaxMatchEvents
	}

	referenced := node.referencedFields(selections)
	var out []Match
	for i, ev := range events {
		if i >= maxEvents {
			break
		}
		cache := map[string]bool{}
		matched, err := node.eval(&ev, selections, cache)
		if err != nil {
			return nil, err
		}
		if !matched {
			continue
		}
		fields := map[string]string{}
		for name := range referenced {
			if v, present := lookupField(ev.Fields, name); present {
				fields[name] = v
			}
		}
		out = append(out, Match{RuleID: rule.ID, TechniqueID: primaryTech, EventIndex: i, Fields: fields})
	}
	return out, nil
}

// ---- condition AST ----

type condNode interface {
	eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error)
	referencedFields(selections map[string]any) map[string]struct{}
}

type selNode struct{ name string }
type notNode struct{ child condNode }
type andNode struct{ children []condNode }
type orNode struct{ children []condNode }

// quantNode is `1 of X` (all=false) or `all of X` (all=true) where targets is
// the resolved set of selection names.
type quantNode struct {
	all     bool
	targets []string
}

func (n selNode) eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error) {
	if v, ok := cache[n.name]; ok {
		return v, nil
	}
	res, err := evalSelection(selections[n.name], ev)
	if err != nil {
		return false, err
	}
	cache[n.name] = res
	return res, nil
}
func (n selNode) referencedFields(selections map[string]any) map[string]struct{} {
	return selectionFields(selections[n.name])
}

func (n notNode) eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error) {
	v, err := n.child.eval(ev, selections, cache)
	if err != nil {
		return false, err
	}
	return !v, nil
}
func (n notNode) referencedFields(selections map[string]any) map[string]struct{} {
	return n.child.referencedFields(selections)
}

func (n andNode) eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error) {
	for _, c := range n.children {
		v, err := c.eval(ev, selections, cache)
		if err != nil {
			return false, err
		}
		if !v {
			return false, nil
		}
	}
	return true, nil
}
func (n andNode) referencedFields(selections map[string]any) map[string]struct{} {
	return mergeFieldSets(n.children, selections)
}

func (n orNode) eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error) {
	for _, c := range n.children {
		v, err := c.eval(ev, selections, cache)
		if err != nil {
			return false, err
		}
		if v {
			return true, nil
		}
	}
	return false, nil
}
func (n orNode) referencedFields(selections map[string]any) map[string]struct{} {
	return mergeFieldSets(n.children, selections)
}

func (n quantNode) eval(ev *Event, selections map[string]any, cache map[string]bool) (bool, error) {
	hits := 0
	for _, name := range n.targets {
		v, ok := cache[name]
		if !ok {
			res, err := evalSelection(selections[name], ev)
			if err != nil {
				return false, err
			}
			cache[name] = res
			v = res
		}
		if v {
			hits++
		}
	}
	if n.all {
		return len(n.targets) > 0 && hits == len(n.targets), nil
	}
	return hits >= 1, nil
}
func (n quantNode) referencedFields(selections map[string]any) map[string]struct{} {
	out := map[string]struct{}{}
	for _, name := range n.targets {
		for f := range selectionFields(selections[name]) {
			out[f] = struct{}{}
		}
	}
	return out
}

func mergeFieldSets(children []condNode, selections map[string]any) map[string]struct{} {
	out := map[string]struct{}{}
	for _, c := range children {
		for f := range c.referencedFields(selections) {
			out[f] = struct{}{}
		}
	}
	return out
}

// ---- condition parsing ----

func tokenizeCondition(cond string) ([]string, error) {
	spaced := strings.NewReplacer("(", " ( ", ")", " ) ").Replace(cond)
	tokens := strings.Fields(spaced)
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%w: empty condition", ErrInvalidSigma)
	}
	if len(tokens) > maxConditionTokens {
		return nil, fmt.Errorf("%w: condition has %d tokens, max %d", ErrUnsupportedSigma, len(tokens), maxConditionTokens)
	}
	return tokens, nil
}

type condParser struct {
	tokens     []string
	pos        int
	selections map[string]any
}

func (p *condParser) parse() (condNode, error) {
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, fmt.Errorf("%w: trailing token %q in condition", ErrUnsupportedSigma, p.tokens[p.pos])
	}
	return node, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.tokens) {
		return p.tokens[p.pos]
	}
	return ""
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	children := []condNode{left}
	for strings.EqualFold(p.peek(), "or") {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return orNode{children: children}, nil
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	children := []condNode{left}
	for strings.EqualFold(p.peek(), "and") {
		p.pos++
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return andNode{children: children}, nil
}

func (p *condParser) parseUnary() (condNode, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.pos++
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parseAtom()
}

func (p *condParser) parseAtom() (condNode, error) {
	tok := p.peek()
	if tok == "" {
		return nil, fmt.Errorf("%w: unexpected end of condition", ErrInvalidSigma)
	}
	if tok == "(" {
		p.pos++
		node, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("%w: unbalanced parentheses in condition", ErrUnsupportedSigma)
		}
		p.pos++
		return node, nil
	}
	// Grammar keywords (1/all/any/and/or/not/of/them) are reserved: a selection
	// named exactly like one is treated as the operator, so such a condition is
	// rejected as unsupported rather than silently mismatched. SigmaHQ rules do
	// not use these as selection names.
	low := strings.ToLower(tok)
	if low == "1" || low == "all" || low == "any" {
		return p.parseQuantifier()
	}
	if low == "and" || low == "or" || low == "not" || low == ")" || low == "of" || low == "them" {
		return nil, fmt.Errorf("%w: unexpected %q in condition", ErrUnsupportedSigma, tok)
	}
	// bare selection reference
	p.pos++
	if _, ok := p.selections[tok]; !ok {
		return nil, fmt.Errorf("%w: unknown selection %q in condition", ErrUnsupportedSigma, tok)
	}
	return selNode{name: tok}, nil
}

func (p *condParser) parseQuantifier() (condNode, error) {
	q := strings.ToLower(p.tokens[p.pos])
	p.pos++
	all := q == "all"
	if !strings.EqualFold(p.peek(), "of") {
		return nil, fmt.Errorf("%w: expected `of` after quantifier", ErrUnsupportedSigma)
	}
	p.pos++
	target := p.peek()
	if target == "" {
		return nil, fmt.Errorf("%w: missing quantifier target", ErrInvalidSigma)
	}
	p.pos++
	var names []string
	if strings.EqualFold(target, "them") {
		names = p.selectionNames(func(string) bool { return true })
	} else if strings.HasSuffix(target, "*") {
		prefix := strings.TrimSuffix(target, "*")
		names = p.selectionNames(func(n string) bool { return strings.HasPrefix(n, prefix) })
	} else {
		if _, ok := p.selections[target]; !ok {
			return nil, fmt.Errorf("%w: unknown selection %q in quantifier", ErrUnsupportedSigma, target)
		}
		names = []string{target}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: quantifier target %q matched no selection", ErrUnsupportedSigma, target)
	}
	return quantNode{all: all, targets: names}, nil
}

func (p *condParser) selectionNames(keep func(string) bool) []string {
	var names []string
	for name := range p.selections {
		if keep(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// ---- selection evaluation ----

func evalSelection(sel any, ev *Event) (bool, error) {
	switch v := sel.(type) {
	case nil:
		return false, nil
	case map[string]any:
		return evalFieldMap(v, ev)
	case map[any]any:
		return evalFieldMap(normalizeAnyMap(v), ev)
	case []any:
		// list of sub-selections (OR); string items are keyword searches.
		for _, item := range v {
			switch it := item.(type) {
			case map[string]any:
				ok, err := evalFieldMap(it, ev)
				if err != nil {
					return false, err
				}
				if ok {
					return true, nil
				}
			case map[any]any:
				ok, err := evalFieldMap(normalizeAnyMap(it), ev)
				if err != nil {
					return false, err
				}
				if ok {
					return true, nil
				}
			default:
				if kw := asString(it); kw != "" && eventContainsKeyword(ev, kw) {
					return true, nil
				}
			}
		}
		return false, nil
	default:
		return false, fmt.Errorf("%w: unsupported selection shape %T", ErrUnsupportedSigma, sel)
	}
}

func evalFieldMap(fields map[string]any, ev *Event) (bool, error) {
	for field, want := range fields {
		ok, err := matchField(field, want, ev)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func matchField(field string, want any, ev *Event) (bool, error) {
	parts := strings.Split(field, "|")
	name := parts[0]
	mods := map[string]bool{}
	for _, mp := range parts[1:] {
		mp = strings.ToLower(strings.TrimSpace(mp))
		if mp == "" {
			continue
		}
		if !supportedModifiers[mp] {
			return false, fmt.Errorf("%w: field modifier %q", ErrUnsupportedSigma, mp)
		}
		mods[mp] = true
	}
	eventVal, present := lookupField(ev.Fields, name)

	if mods["exists"] {
		wantExists := true
		if b, ok := want.(bool); ok {
			wantExists = b
		}
		return present == wantExists, nil
	}

	expected := toStringList(want)
	// Sigma `Field: null` means the field is absent.
	if want == nil || len(expected) == 0 {
		return !present, nil
	}
	if !present {
		return false, nil
	}

	cmp := func(e string) (bool, error) { return compareValue(eventVal, e, mods) }
	if mods["all"] {
		for _, e := range expected {
			ok, err := cmp(e)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	}
	for _, e := range expected {
		ok, err := cmp(e)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

func compareValue(eventVal, expected string, mods map[string]bool) (bool, error) {
	if mods["re"] {
		if len(expected) > maxRegexLen {
			return false, fmt.Errorf("%w: regex exceeds %d bytes", ErrUnsupportedSigma, maxRegexLen)
		}
		re, err := regexp.Compile(expected)
		if err != nil {
			return false, fmt.Errorf("%w: invalid regex %q", ErrUnsupportedSigma, expected)
		}
		return re.MatchString(eventVal), nil
	}
	ev := strings.ToLower(eventVal)
	ex := strings.ToLower(expected)
	switch {
	case mods["contains"]:
		return strings.Contains(ev, ex), nil
	case mods["startswith"]:
		return strings.HasPrefix(ev, ex), nil
	case mods["endswith"]:
		return strings.HasSuffix(ev, ex), nil
	default:
		return ev == ex, nil
	}
}

func eventContainsKeyword(ev *Event, kw string) bool {
	low := strings.ToLower(kw)
	if strings.Contains(strings.ToLower(ev.Raw), low) {
		return true
	}
	for _, v := range ev.Fields {
		if strings.Contains(strings.ToLower(v), low) {
			return true
		}
	}
	return false
}

// lookupField resolves a field name case-insensitively.
func lookupField(fields map[string]string, name string) (string, bool) {
	if v, ok := fields[name]; ok {
		return v, true
	}
	for k, v := range fields {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func toStringList(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, asString(item))
		}
		return out
	default:
		return []string{asString(v)}
	}
}

func selectionFields(sel any) map[string]struct{} {
	out := map[string]struct{}{}
	collect := func(m map[string]any) {
		for field := range m {
			out[strings.Split(field, "|")[0]] = struct{}{}
		}
	}
	switch v := sel.(type) {
	case map[string]any:
		collect(v)
	case map[any]any:
		collect(normalizeAnyMap(v))
	case []any:
		for _, item := range v {
			switch it := item.(type) {
			case map[string]any:
				collect(it)
			case map[any]any:
				collect(normalizeAnyMap(it))
			}
		}
	}
	return out
}

func normalizeAnyMap(m map[any]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[asString(k)] = v
	}
	return out
}
