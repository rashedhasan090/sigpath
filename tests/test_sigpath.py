import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sigpath

def run(text, files=None):
    with tempfile.TemporaryDirectory() as d:
        for n, c in (files or {}).items():
            open(os.path.join(d, n), "w").write(c)
        p = os.path.join(d, "Dockerfile")
        open(p, "w").write(text)
        r = sigpath.analyze(p)
        return r, {f["code"] for f in r["findings"]}

class T(unittest.TestCase):
    def test_compound_shell(self):
        _, c = run("FROM a\nENTRYPOINT ./m.sh && node s.js\n")
        self.assertIn("SIGNAL_SWALLOWED", c)
    def test_exec_prefix_ok(self):
        _, c = run("FROM a\nCMD exec myapp --x\n")
        self.assertNotIn("SIGNAL_SWALLOWED", c); self.assertNotIn("SHELL_WRAPPER", c)
    def test_simple_shell_warns(self):
        _, c = run("FROM a\nCMD myapp --x\n")
        self.assertIn("SHELL_WRAPPER", c)
    def test_cmd_ignored(self):
        r, c = run("FROM a\nENTRYPOINT myapp\nCMD [\"--p\"]\n")
        self.assertIn("CMD_IGNORED", c)
        self.assertEqual(r["argv"], ["/bin/sh", "-c", "myapp"])
    def test_exec_combo(self):
        r, c = run("FROM a\nENTRYPOINT [\"myapp\"]\nCMD [\"--p\"]\n")
        self.assertEqual(r["argv"], ["myapp", "--p"]); self.assertFalse(c)
    def test_badjson(self):
        _, c = run("FROM a\nCMD ['a', 'b']\n")
        self.assertIn("BAD_JSON_EXEC", c)
    def test_no_expand(self):
        _, c = run("FROM a\nCMD [\"echo\", \"$HOME\"]\n")
        self.assertIn("EXEC_NO_EXPAND", c)
    def test_npm(self):
        _, c = run("FROM a\nCMD [\"npm\", \"start\"]\n")
        self.assertIn("NO_FORWARD_RUNNER", c)
    def test_tini_clean(self):
        r, c = run("FROM a\nENTRYPOINT [\"tini\",\"--\"]\nCMD [\"node\",\"s.js\"]\n")
        self.assertFalse(c)
    def test_node_info(self):
        _, c = run("FROM a\nCMD [\"node\",\"s.js\"]\n")
        self.assertIn("PID1_NO_DEFAULT_HANDLER", c)
    def test_script_noexec(self):
        _, c = run("FROM a\nCOPY s.sh /s.sh\nENTRYPOINT [\"/s.sh\"]\n", {"s.sh": "#!/bin/sh\necho hi\nmyapp\n"})
        self.assertIn("WRAPPER_NO_EXEC", c)
    def test_script_exec(self):
        _, c = run("FROM a\nCOPY s.sh /s.sh\nENTRYPOINT [\"/s.sh\"]\n", {"s.sh": "#!/bin/sh\nexec myapp\n"})
        self.assertNotIn("WRAPPER_NO_EXEC", c)
    def test_stopsignal(self):
        _, c = run("FROM a\nCMD [\"x\"]\nSTOPSIGNAL SIGTERMM\n")
        self.assertIn("BAD_STOPSIGNAL", c)
    def test_last_wins_and_multistage(self):
        r, c = run("FROM a AS b\nCMD [\"x\"]\nFROM c\nCMD [\"y\"]\nCMD [\"z\"]\n")
        self.assertEqual(r["argv"], ["z"]); self.assertIn("SHADOWED_CMD", c)
    def test_continuation(self):
        r, _ = run("FROM a\nCMD [\"a\", \\\n  \"b\"]\n")
        self.assertEqual(r["argv"], ["a", "b"])
    def test_shell_instruction(self):
        r, _ = run("FROM a\nSHELL [\"/bin/bash\",\"-c\"]\nCMD x && y\n")
        self.assertEqual(r["argv"][0], "/bin/bash")

if __name__ == "__main__":
    unittest.main()
