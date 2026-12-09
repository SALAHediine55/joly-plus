//go:build linux

package main

import "testing"

func TestFlowNumber(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want int
	}{
		{name: "flow zero", in: "flow:0", want: 0},
		{name: "flow five", in: "flow:5", want: 5},
		{name: "missing prefix", in: "hello", want: -1},
		{name: "empty number", in: "flow:", want: -1},
		{name: "negative number", in: "flow:-1", want: -1},
		{name: "out of range", in: "flow:6", want: -1},
		{name: "not a number", in: "flow:x", want: -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := flowNumber([]byte(tt.in)); got != tt.want {
				t.Fatalf("flowNumber(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}
