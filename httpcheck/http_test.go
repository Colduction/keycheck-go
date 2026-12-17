package httpcheck

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/colduction/keycheck-go"
)

type untouchedBody struct{}

func (untouchedBody) Read([]byte) (int, error) {
	panic("response body read")
}

func (untouchedBody) Close() error {
	panic("response body closed")
}

type forkHeader map[string][]string

// TestAddress checks exact caller-supplied text and independent presence.
func TestAddress(t *testing.T) {
	for _, test := range []struct {
		name  string
		input Input
	}{
		{name: "absent"},
		{
			name: "absent with metadata",
			input: Input{
				StatusCode: http.StatusOK,
				Header:     http.Header{"X-Example": {"header"}},
				Trailer:    http.Header{"X-Example": {"trailer"}},
				Body:       []byte("ready"),
			},
		},
		{name: "address only", input: Input{Address: "https://example.com/ready"}},
		{
			name: "case escaping query fragment",
			input: Input{
				Address:    "HTTPS://Example.COM/Ready%2fNow?q=A%2FB&x=One+Two#Part",
				StatusCode: http.StatusOK,
				Header:     http.Header{"X-Example": {"header"}},
				Trailer:    http.Header{"X-Example": {"trailer"}},
				Body:       []byte("ready"),
			},
		},
		{name: "surrounding whitespace", input: Input{Address: " https://example.com/ready\t"}},
		{name: "whitespace only", input: Input{Address: " \t\n"}},
		{name: "malformed", input: Input{Address: "://%zz not a URL"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, present := Address(test.input)
			if got != test.input.Address || present != (test.input.Address != "") {
				t.Fatalf("Address = %q, %v; want %q, %v", got, present, test.input.Address, test.input.Address != "")
			}
		})
	}
}

// TestAddressRules checks [Address] through [keycheck.StringKey] operators.
func TestAddressRules(t *testing.T) {
	const address = "https://example.com/ready?state=ok#result"
	for _, test := range []struct {
		name    string
		address string
		right   string
		op      keycheck.Operator
		want    bool
	}{
		{"equal", address, address, keycheck.EqualTo, true},
		{"equal mismatch", address, "https://example.com/failed", keycheck.EqualTo, false},
		{"case sensitive", address, "HTTPS://example.com/ready?state=ok#result", keycheck.EqualTo, false},
		{"contains", address, "?state=ok", keycheck.Contains, true},
		{"contains mismatch", address, "state=failed", keycheck.Contains, false},
		{"prefix", address, "https://example.com/", keycheck.StartsWith, true},
		{"prefix mismatch", address, "http://", keycheck.StartsWith, false},
		{"suffix", address, "#result", keycheck.EndsWith, true},
		{"suffix mismatch", address, "#failed", keycheck.EndsWith, false},
		{"regex", address, `^https://example\.com/ready\?state=ok#result$`, keycheck.MatchesRegex, true},
		{"regex mismatch", address, `/failed$`, keycheck.MatchesRegex, false},
		{"exists", address, "ignored", keycheck.Exists, true},
		{"does not exist", address, "ignored", keycheck.DoesNotExist, false},
		{"absent exists", "", "ignored", keycheck.Exists, false},
		{"absent does not exist", "", "ignored", keycheck.DoesNotExist, true},
		{"malformed exists", "://%zz", "ignored", keycheck.Exists, true},
		{"absent equal", "", "", keycheck.EqualTo, false},
		{"not equal", address, "other", keycheck.NotEqualTo, true},
		{"absent not equal", "", "other", keycheck.NotEqualTo, false},
		{"does not contain", address, "failed", keycheck.DoesNotContain, true},
		{"absent does not contain", "", "failed", keycheck.DoesNotContain, false},
		{"does not start with", address, "http://", keycheck.DoesNotStartWith, true},
		{"absent does not start with", "", "http://", keycheck.DoesNotStartWith, false},
		{"does not end with", address, "#failed", keycheck.DoesNotEndWith, true},
		{"absent does not end with", "", "#failed", keycheck.DoesNotEndWith, false},
		{"does not match regex", address, `/failed$`, keycheck.DoesNotMatchRegex, true},
		{"absent does not match regex", "", `/failed$`, keycheck.DoesNotMatchRegex, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			program, err := keycheck.Compile(keycheck.Chain[Input]{
				Status: keycheck.Success,
				Mode:   keycheck.And,
				Keys:   []keycheck.Key[Input]{keycheck.StringKey(Address, test.op, test.right)},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := program.Evaluate(Input{Address: test.address}, keycheck.None)
			if err != nil || result.Matched != test.want {
				t.Fatalf("Evaluate = %+v, %v; want matched %v", result, err, test.want)
			}
		})
	}
}

// TestBody checks borrowed bytes and length with independent presence semantics.
func TestBody(t *testing.T) {
	empty := keycheck.MustCompile(keycheck.Chain[Input]{
		Status: keycheck.Success,
		Keys:   []keycheck.Key[Input]{keycheck.StringKey(Body, keycheck.EqualTo, "")},
	})
	missing := keycheck.MustCompile(keycheck.Chain[Input]{
		Status: keycheck.Success,
		Keys:   []keycheck.Key[Input]{keycheck.StringKey(Body, keycheck.DoesNotExist, "")},
	})
	for _, test := range []struct {
		name    string
		body    []byte
		present bool
	}{
		{name: "absent"},
		{name: "empty", body: []byte{}, present: true},
		{name: "bytes", body: []byte("ready"), present: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := Input{Body: test.body}
			got, present := Body(input)
			if present != test.present || !slices.Equal(got, test.body) {
				t.Fatalf("Body = %q, %v; want %q, %v", got, present, test.body, test.present)
			}
			if len(got) > 0 && &got[0] != &test.body[0] {
				t.Fatal("Body copied the supplied bytes")
			}
			length, present := BodyLength(input)
			if length != int64(len(test.body)) || present != test.present {
				t.Fatalf("BodyLength = %d, %v; want %d, %v", length, present, len(test.body), test.present)
			}
			if result, err := empty.Evaluate(input, keycheck.None); err != nil || result.Matched != (test.present && length == 0) {
				t.Fatalf("empty body = %+v, %v", result, err)
			}
			if result, err := missing.Evaluate(input, keycheck.None); err != nil || result.Matched == test.present {
				t.Fatalf("missing body = %+v, %v", result, err)
			}
		})
	}
}

// TestBodyStringKey checks allocation-free evaluation and reuse of the caller's body buffer.
func TestBodyStringKey(t *testing.T) {
	const suffix = "Key\x00\xff"
	input := Input{Body: make([]byte, 64<<10)}
	copy(input.Body[len(input.Body)-len(suffix):], suffix)
	program := keycheck.MustCompile(keycheck.Chain[Input]{
		Status: keycheck.Success,
		Mode:   keycheck.And,
		Keys: []keycheck.Key[Input]{
			keycheck.StringKey(Body, keycheck.Contains, "key", keycheck.IgnoreCase),
			keycheck.StringKey(Body, keycheck.EndsWith, "\x00\xff"),
		},
	})
	if got := testing.AllocsPerRun(100, func() {
		if result, err := program.Evaluate(input, keycheck.None); err != nil || !result.Matched {
			t.Fatalf("Evaluate = %+v, %v", result, err)
		}
	}); got != 0 {
		t.Fatalf("Evaluate allocated %g times, want 0", got)
	}
	input.Body[len(input.Body)-1] = 'x'
	if result, err := program.Evaluate(input, keycheck.None); err != nil || result.Matched {
		t.Fatalf("Evaluate after body change = %+v, %v", result, err)
	}
}

// TestStatusCode checks that only zero denotes absence, independently of other metadata.
func TestStatusCode(t *testing.T) {
	for _, code := range []int{0, http.StatusOK, http.StatusServiceUnavailable, -1} {
		input := Input{StatusCode: code, Header: map[string][]string{"X-Example": {"present"}}}
		got, present := StatusCode(input)
		if got != int64(code) || present != (code != 0) {
			t.Fatalf("StatusCode = %d, %v; want %d, %v", got, present, code, code != 0)
		}
	}
}

// TestHeaderAndTrailer checks canonical lookup and first-value versus map-entry presence.
func TestHeaderAndTrailer(t *testing.T) {
	for _, source := range []struct {
		first keycheck.Selector[Input, string]
		all   keycheck.Selector[Input, []string]
		name  string
	}{
		{name: "header", first: Header("x-example"), all: HeaderValues("X-EXAMPLE")},
		{name: "trailer", first: Trailer("x-example"), all: TrailerValues("X-EXAMPLE")},
	} {
		t.Run(source.name, func(t *testing.T) {
			for _, test := range []struct {
				name         string
				metadata     map[string][]string
				values       []string
				firstPresent bool
				allPresent   bool
			}{
				{name: "nil map"},
				{name: "empty map", metadata: map[string][]string{}},
				{name: "missing", metadata: map[string][]string{"Other": {"value"}}},
				{name: "nil values", metadata: map[string][]string{"X-Example": nil}, allPresent: true},
				{name: "empty values", metadata: map[string][]string{"X-Example": {}}, values: []string{}, allPresent: true},
				{name: "empty first", metadata: map[string][]string{"X-Example": {"", "second"}}, values: []string{"", "second"}, firstPresent: true, allPresent: true},
				{name: "multiple values", metadata: map[string][]string{"X-Example": {"first", "second"}}, values: []string{"first", "second"}, firstPresent: true, allPresent: true},
				{name: "noncanonical map key", metadata: map[string][]string{"x-example": {"value"}}},
			} {
				t.Run(test.name, func(t *testing.T) {
					unrelated := map[string][]string{"X-Example": {"wrong field"}}
					input := Input{Header: test.metadata, Trailer: unrelated}
					if source.name == "trailer" {
						input.Header, input.Trailer = unrelated, test.metadata
					}
					var wantFirst string
					if len(test.values) > 0 {
						wantFirst = test.values[0]
					}
					if got, present := source.first(input); got != wantFirst || present != test.firstPresent {
						t.Fatalf("first value = %q, %v; want %q, %v", got, present, wantFirst, test.firstPresent)
					}
					got, present := source.all(input)
					if !slices.Equal(got, test.values) || (got == nil) != (test.values == nil) || present != test.allPresent {
						t.Fatalf("all values = %#v, %v; want %#v, %v", got, present, test.values, test.allPresent)
					}
					if len(got) > 0 && &got[0] != &test.metadata["X-Example"][0] {
						t.Fatal("selector copied the supplied values")
					}
				})
			}
		})
	}
}

// TestInputNamedHeaderMaps checks direct assignment and borrowing of distinct named map types.
func TestInputNamedHeaderMaps(t *testing.T) {
	standard := http.Header{"X-Example": {"standard"}}
	fork := forkHeader{"X-Example": {"fork"}}
	input := Input{Header: standard, Trailer: fork}
	standard["X-Added"] = []string{"header"}
	fork["X-Added"] = []string{"trailer"}
	if got, present := Header("X-Added")(input); got != "header" || !present {
		t.Fatalf("Header = %q, %v; want borrowed named header map", got, present)
	}
	if got, present := Trailer("X-Added")(input); got != "trailer" || !present {
		t.Fatalf("Trailer = %q, %v; want borrowed named trailer map", got, present)
	}
	values, present := HeaderValues("X-Example")(input)
	if !present || &values[0] != &standard["X-Example"][0] {
		t.Fatal("HeaderValues did not borrow standard header values")
	}
	values, present = TrailerValues("X-Example")(input)
	if !present || &values[0] != &fork["X-Example"][0] {
		t.Fatal("TrailerValues did not borrow fork header values")
	}
}

// TestEvaluateLeavesResponseBodyUntouched checks field mapping, allocations, and shared immutable input.
func TestEvaluateLeavesResponseBodyUntouched(t *testing.T) {
	address := "https://example.com/ready"
	body := []byte(`{"ready":true}`)
	program, err := keycheck.Compile(keycheck.Chain[Input]{
		Status: keycheck.Success,
		Mode:   keycheck.And,
		Keys: []keycheck.Key[Input]{
			keycheck.StringKey(Address, keycheck.EqualTo, "https://example.com/ready"),
			keycheck.IntKey(StatusCode, keycheck.EqualTo, http.StatusOK),
			keycheck.StringKey(Header("content-type"), keycheck.Contains, "application/json"),
			keycheck.ListKey(HeaderValues("x-state"), keycheck.Contains, "ready"),
			keycheck.StringKey(Trailer("x-checksum"), keycheck.EqualTo, "verified"),
			keycheck.ListKey(TrailerValues("x-checksum"), keycheck.Contains, "verified"),
			keycheck.BytesKey(Body, keycheck.Contains, []byte(`"ready":true`)),
			keycheck.StringKey(Body, keycheck.MatchesRegex, `"ready":true`),
			keycheck.IntKey(BodyLength, keycheck.EqualTo, int64(len(body))),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	responseBody := &untouchedBody{}
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": {"application/json"},
			"X-State":      {"pending", "ready"},
		},
		Trailer: http.Header{"X-Checksum": {"verified"}},
		Body:    responseBody,
	}
	input := Input{Address: address, StatusCode: response.StatusCode, Header: response.Header, Trailer: response.Trailer, Body: body}
	result, err := program.Evaluate(input, keycheck.None)
	if err != nil || !result.Matched || result.Status != keycheck.Success || result.Chain != 0 {
		t.Fatalf("Evaluate = %+v, %v", result, err)
	}
	if response.Body != responseBody {
		t.Fatal("Evaluate replaced the response body")
	}
	if got := testing.AllocsPerRun(100, func() {
		result, err := program.Evaluate(input, keycheck.None)
		if err != nil || !result.Matched || result.Status != keycheck.Success {
			t.Fatalf("Evaluate = %+v, %v", result, err)
		}
	}); got != 0 {
		t.Fatalf("Evaluate allocated %g times; want 0", got)
	}
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				result, err := program.Evaluate(input, keycheck.None)
				if err != nil || !result.Matched || result.Status != keycheck.Success {
					t.Errorf("concurrent Evaluate = %+v, %v", result, err)
					return
				}
			}
		})
	}
	workers.Wait()
}

// Example maps a supplied address, response fields, and an already available body into an input.
func Example() {
	program, err := keycheck.Compile(keycheck.Chain[Input]{
		Status: keycheck.Success,
		Mode:   keycheck.And,
		Keys: []keycheck.Key[Input]{
			keycheck.StringKey(Address, keycheck.EqualTo, "https://example.com/ready"),
			keycheck.IntKey(StatusCode, keycheck.EqualTo, http.StatusOK),
			keycheck.StringKey(Header("Content-Type"), keycheck.Contains, "application/json"),
			keycheck.StringKey(Body, keycheck.Contains, `"ready":true`),
		},
	})
	if err != nil {
		panic(err)
	}
	response := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
	}
	input := Input{
		Address:    "https://example.com/ready",
		StatusCode: response.StatusCode,
		Header:     response.Header,
		Trailer:    response.Trailer,
		Body:       []byte(`{"ready":true}`),
	}
	result, err := program.Evaluate(input, keycheck.None)
	if err != nil {
		panic(err)
	}
	fmt.Println(result.Status, result.Matched)
}

// BenchmarkBody compares string and byte patterns on alternating misses and late matches.
func BenchmarkBody(b *testing.B) {
	const (
		row     = `{"id":123,"name":"sample","ok":true,"tags":["x","b"]},`
		pattern = `"status":"success"`
	)
	for _, size := range []int{4096, 65536} {
		miss := bytes.Repeat([]byte(row), size/len(row)+1)[:size]
		hit := bytes.Clone(miss)
		copy(hit[size-len(pattern):], pattern)
		inputs := [...]Input{{Body: miss}, {Body: hit}}
		for _, name := range []string{"StringKey", "BytesKey"} {
			b.Run(fmt.Sprintf("bytes=%d/%s", size, name), func(b *testing.B) {
				var key keycheck.Key[Input]
				if name == "StringKey" {
					key = keycheck.StringKey(Body, keycheck.Contains, pattern)
				} else {
					key = keycheck.BytesKey(Body, keycheck.Contains, []byte(pattern))
				}
				program := keycheck.MustCompile(keycheck.Chain[Input]{
					Status: keycheck.Success,
					Keys:   []keycheck.Key[Input]{key},
				})
				b.ReportAllocs()
				b.SetBytes(int64(size))
				var i int
				for b.Loop() {
					if got, err := program.Evaluate(inputs[i], keycheck.None); err != nil || got.Matched != (i == 1) {
						b.Fatalf("Evaluate = %+v, %v", got, err)
					}
					i ^= 1
				}
			})
		}
	}
}

// BenchmarkEvaluate measures selectors with shared immutable HTTP metadata and body bytes.
func BenchmarkEvaluate(b *testing.B) {
	chain := keycheck.Chain[Input]{
		Status: keycheck.Success,
		Mode:   keycheck.And,
		Keys: []keycheck.Key[Input]{
			keycheck.IntKey(StatusCode, keycheck.EqualTo, http.StatusOK),
			keycheck.StringKey(Header("Content-Type"), keycheck.Contains, "application/json"),
			keycheck.StringKey(Body, keycheck.Contains, `"ready":true`),
		},
	}
	program, err := keycheck.Compile(chain)
	if err != nil {
		b.Fatal(err)
	}
	chain.Keys[2] = keycheck.BytesKey(Body, keycheck.Contains, []byte(`"ready":true`))
	withBytes, err := keycheck.Compile(chain)
	if err != nil {
		b.Fatal(err)
	}
	chain.Keys = append(chain.Keys, keycheck.StringKey(Address, keycheck.EqualTo, "https://example.com/ready"))
	withAddress, err := keycheck.Compile(chain)
	if err != nil {
		b.Fatal(err)
	}
	input := Input{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       []byte(`{"ready":true}`),
	}
	addressInput := input
	addressInput.Address = "https://example.com/ready"
	for _, benchmark := range []struct {
		name     string
		program  *keycheck.Program[Input]
		input    Input
		parallel bool
	}{
		{"Serial", program, input, false},
		{"Parallel", program, input, true},
		{"BytesSerial", withBytes, input, false},
		{"BytesParallel", withBytes, input, true},
		{"WithAddressSerial", withAddress, addressInput, false},
		{"WithAddressParallel", withAddress, addressInput, true},
	} {
		b.Run(benchmark.name, func(b *testing.B) {
			b.ReportAllocs()
			if benchmark.parallel {
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						if result, err := benchmark.program.Evaluate(benchmark.input, keycheck.None); err != nil || !result.Matched {
							b.Errorf("Evaluate = %+v, %v", result, err)
							return
						}
					}
				})
				return
			}
			for b.Loop() {
				if result, err := benchmark.program.Evaluate(benchmark.input, keycheck.None); err != nil || !result.Matched {
					b.Fatalf("Evaluate = %+v, %v", result, err)
				}
			}
		})
	}
}
