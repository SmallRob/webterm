package sftpx

import "testing"

// TestClean 覆盖远端路径规范化：绝对化、消 ..、剔除 NUL、根归一。
func TestClean(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "/"},
		{"/", "/"},
		{"root", "/root"},
		{"/root/", "/root"},
		{"/a/../b", "/b"},
		{"/a/../../etc", "/etc"},
		{"/../..", "/"},
		{"/a\x00b", "/ab"},
		{"  /tmp/x  ", "/tmp/x"},
		{"/./a//b", "/a/b"},
	}
	for _, c := range cases {
		if got := Clean(c.in); got != c.want {
			t.Errorf("Clean(%q) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}
