package main

import (
	"strings"
	"testing"
)

func TestJavaSpans(t *testing.T) {
	src := `package a; // class Fake {
/* class Fake2 { */
@Path(value = {"a", "b"})
public class Outer<T extends Foo> extends Bar implements Baz {
  static { init(); }
  private final String s = "class X { \" {";
  char c = '{', d = '\'';
  int[] xs = {1, 2};
  public Outer(int a) throws A, B {
    this.a = a;
  }
  @Get({"x"}) @Deprecated
  public <U> List<U> unzip(
      @Q(name = "f") String file,
      Class<?> k) throws IOException {
    if (file.equals(Foo.class)) {
      run(new Runnable() {
        public void run() {
          go();
        }
      });
    }
    list.forEach(x -> {
      use(x);
    });
    for (int i = 0; i < 3; i++) { a(); }
    return new ArrayList<Map<String, a.b.C>>() {{ add(1); }};
  }
  abstract void noBody();
  interface In { default void def() { x(); } }
  enum E { A, B; void e() {
    y(); } }
  record P(int x, int y) { P {
      check(x);
    } }
  String text = """
    class Z { void z() {
    """;
  void last() { }
}
`
	s := spansOf("A.java", []byte(src))
	line := func(needle string) int {
		i := strings.Index(src, needle)
		if i < 0 {
			t.Fatalf("no %q", needle)
		}
		return 1 + strings.Count(src[:i], "\n")
	}
	for _, c := range []struct{ at, class, method string }{
		{"this.a = a", "Outer", "Outer"},
		{"if (file", "Outer", "unzip"},
		{"go();", "", "run"},
		{"use(x);", "Outer", "unzip"},
		{"{{ add(1)", "", "unzip"},
		{"abstract void", "Outer", ""},
		{"static { init", "Outer", ""},
		{"int[] xs", "Outer", ""},
		{"x(); } }", "In", "def"},
		{"y(); } }", "E", "e"},
		{"check(x);", "P", "P"},
		{"void last()", "Outer", "last"},
	} {
		n := line(c.at)
		if class, method := s.innermost(n, true), s.innermost(n, false); class != c.class || method != c.method {
			t.Errorf("%s: %q.%q, want %q.%q", c.at, class, method, c.class, c.method)
		}
	}
	for _, sp := range s {
		if strings.HasPrefix(sp.Name, "Fake") || sp.Name == "X" || sp.Name == "Z" {
			t.Errorf("%+v is in a comment or a string", sp)
		}
	}
}

func TestPythonSpans(t *testing.T) {
	src := `"""doc
def fake():
"""
import os

def top(a,
        b="def x():"):
    # class Fake:
    return (1,
2)

class C(Base):
    x = '''
def fake2():
'''

    @route("/")
    async def m(self):
        s = "it's \
def fake3():"
        def inner():
            pass
        return inner
# comment at column 0
        y = 1

    def n(self): return 1

if True:
	def tabbed():
		z = 1
after = 1
`
	s := spansOf("a.py", []byte(src))
	want := map[int]string{ // 1-based lines
		2: "", 6: "top", 9: "top", 10: "top", 11: "", 12: "C", 14: "C", 17: "C", 18: "C.m", 20: "C.m",
		22: "C.m.inner", 23: "C.m", 25: "C.m", 27: "C.n", 30: "tabbed", 31: "tabbed", 32: "",
	}
	for l, w := range want {
		if got := s.path(l); got != w {
			t.Errorf("line %d: %q, want %q\n%+v", l, got, w, s)
		}
	}
}

// Whatever the file holds, spans lie inside it, end after they start and have
// names from it: a label can't be matched by a line that isn't there.
func FuzzSpans(f *testing.F) {
	f.Add("class A { void m() { x(); } }", true)
	f.Add("class A {{{{ \"\"\" ' /* ", true)
	f.Add("@A({\"x\"}) record R(int a) { R { } }", true)
	f.Add("class A:\n  def m(self):\n    '''\n\n  x = (\n", false)
	f.Add("def a(): return 1\\\n\n\tdef b():\r\n\\", false)
	f.Fuzz(func(t *testing.T, src string, java bool) {
		file := "a.py"
		if java {
			file = "A.java"
		}
		lines, prev := 1+strings.Count(src, "\n"), 0
		for _, s := range spansOf(file, []byte(src)) {
			if s.Start < 1 || s.End < s.Start || s.End > lines {
				t.Fatalf("%+v in a file of %d lines", s, lines)
			}
			if s.Start < prev {
				t.Fatalf("%+v is out of order", s)
			}
			prev = s.Start
			last := s.Name[strings.LastIndexByte(s.Name, '.')+1:]
			if !strings.Contains(src, last) {
				t.Fatalf("%q isn't in the source", s.Name)
			}
		}
	})
}
