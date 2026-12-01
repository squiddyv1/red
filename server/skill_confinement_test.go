package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// skillFixture builds a skillDir with a "demo" skill containing the same
// symlink matrix as the workspace fixture, plus an escaping skill directory
// symlink "evil-skill", a sibling "other" skill and an in-root "alias-skill".
type skillFixture struct {
	skillDir      string
	skillRoot     string
	outside       string
	outsideSecret string
	outsideDir    string
}

func newSkillFixture(t *testing.T) skillFixture {
	t.Helper()
	base := t.TempDir()
	skillDir := filepath.Join(base, "skills")
	skillRoot := filepath.Join(skillDir, "demo")
	otherSkill := filepath.Join(skillDir, "other")
	refs := filepath.Join(skillRoot, "references")
	outside := filepath.Join(base, "outside")
	outsideDir := filepath.Join(outside, "dir")

	for _, d := range []string{refs, otherSkill, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outsideSecret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("---\nname: leaked\ndescription: secret\n---\nTOP_SECRET\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("DIR_SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillRoot, "SKILL.md"), []byte("---\nname: demo\ndescription: demo skill\n---\nDEMO_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(refs, "doc.md"), []byte("REF_DOC"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherSkill, "SKILL.md"), []byte("---\nname: other\ndescription: other\n---\nOTHER_SECRET\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mustSymlink(t, outsideSecret, filepath.Join(skillRoot, "out-file.md"))
	mustSymlink(t, outsideDir, filepath.Join(skillRoot, "out-dir"))
	mustSymlink(t, "SKILL.md", filepath.Join(skillRoot, "in-file-rel.md"))
	mustSymlink(t, filepath.Join(skillRoot, "SKILL.md"), filepath.Join(skillRoot, "in-file-abs.md"))
	mustSymlink(t, "references", filepath.Join(skillRoot, "in-dir-rel"))
	mustSymlink(t, refs, filepath.Join(skillRoot, "in-dir-abs"))
	mustSymlink(t, filepath.Join(outside, "missing.md"), filepath.Join(skillRoot, "broken-out.md"))
	mustSymlink(t, "missing-inside.md", filepath.Join(skillRoot, "broken-in.md"))
	mustSymlink(t, "loop-b", filepath.Join(skillRoot, "loop-a"))
	mustSymlink(t, "loop-a", filepath.Join(skillRoot, "loop-b"))
	mustSymlink(t, filepath.Join("..", "..", "..", "outside", "secret.txt"), filepath.Join(refs, "rel-escape-file.md"))
	mustSymlink(t, filepath.Join("..", "..", "..", "outside", "dir"), filepath.Join(refs, "rel-escape-dir"))
	mustSymlink(t, filepath.Join("..", "SKILL.md"), filepath.Join(refs, "rel-inside.md"))
	mustSymlink(t, filepath.Join("..", "other", "SKILL.md"), filepath.Join(skillRoot, "cross-skill.md"))
	// Skill directory itself is a symlink pointing outside skillDir.
	mustSymlink(t, outsideDir, filepath.Join(skillDir, "evil-skill"))
	// Skill directory itself is a symlink staying inside skillDir.
	mustSymlink(t, "demo", filepath.Join(skillDir, "alias-skill"))

	return skillFixture{
		skillDir:      skillDir,
		skillRoot:     skillRoot,
		outside:       outside,
		outsideSecret: outsideSecret,
		outsideDir:    outsideDir,
	}
}

func skillReq(method, name, file string, body any) *http.Request {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, "/api/skills/"+name+"/files/"+file, &buf)
	req.SetPathValue("name", name)
	if file != "" {
		req.SetPathValue("file", file)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestSkillReadFileSymlinkConfinement(t *testing.T) {
	f := newSkillFixture(t)
	s := &Server{skillDir: f.skillDir}

	rejectCases := []struct {
		name  string
		skill string
		file  string
	}{
		{"symlink to outside file", "demo", "out-file.md"},
		{"symlink to outside dir", "demo", "out-dir"},
		{"file under symlink to outside dir", "demo", "out-dir/secret.txt"},
		{"cross-skill symlink", "demo", "cross-skill.md"},
		{"escaping skill dir symlink", "evil-skill", "secret.txt"},
		{"broken symlink outside", "demo", "broken-out.md"},
		{"broken symlink inside", "demo", "broken-in.md"},
		{"symlink loop", "demo", "loop-a"},
		{"dotdot plus symlink in request", "demo", "references/../out-file.md"},
		{"inside symlink plus dotdot in request", "demo", "in-dir-rel/../../outside/secret.txt"},
		{"relative symlink with dotdot escape", "demo", "references/rel-escape-file.md"},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsReadFile(rr, skillReq(http.MethodGet, tc.skill, tc.file, nil))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("fsReadFile(%q, %q) = %d (%s), want 400", tc.skill, tc.file, rr.Code, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), "SECRET") {
				t.Fatalf("fsReadFile(%q, %q) leaked secret content", tc.skill, tc.file)
			}
			assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
		})
	}

	allowCases := []struct {
		skill string
		file  string
		want  string
	}{
		{"demo", "in-file-rel.md", "DEMO_BODY"},
		{"demo", "in-file-abs.md", "DEMO_BODY"},
		{"demo", "in-dir-rel/doc.md", "REF_DOC"},
		{"demo", "in-dir-abs/doc.md", "REF_DOC"},
		{"demo", "references/rel-inside.md", "DEMO_BODY"},
		{"alias-skill", "SKILL.md", "DEMO_BODY"},
	}
	for _, tc := range allowCases {
		t.Run("allow_"+tc.skill+"/"+tc.file, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsReadFile(rr, skillReq(http.MethodGet, tc.skill, tc.file, nil))
			if rr.Code != http.StatusOK {
				t.Fatalf("fsReadFile(%q, %q) = %d (%s), want 200", tc.skill, tc.file, rr.Code, rr.Body.String())
			}
			if !strings.Contains(rr.Body.String(), tc.want) {
				t.Fatalf("fsReadFile(%q, %q) = %s, want %q", tc.skill, tc.file, rr.Body.String(), tc.want)
			}
		})
	}
}

func TestSkillWriteFileSymlinkConfinement(t *testing.T) {
	f := newSkillFixture(t)
	s := &Server{skillDir: f.skillDir}

	rejectCases := []struct {
		name  string
		skill string
		file  string
	}{
		{"symlink to outside file", "demo", "out-file.md"},
		{"symlink to outside dir", "demo", "out-dir"},
		{"existing file under outside dir symlink", "demo", "out-dir/secret.txt"},
		{"nonexistent file under outside dir symlink", "demo", "out-dir/newsub/pwn.md"},
		{"escaping skill dir symlink", "evil-skill", "pwn.md"},
		{"cross-skill symlink", "demo", "cross-skill.md"},
		{"broken symlink outside", "demo", "broken-out.md"},
		{"nonexistent child under broken symlink", "demo", "broken-out.md/pwn.md"},
		{"broken symlink inside", "demo", "broken-in.md"},
		{"symlink loop", "demo", "loop-a"},
		{"dotdot plus symlink in request", "demo", "references/../out-file.md"},
		{"relative symlink with dotdot escape", "demo", "references/rel-escape-file.md"},
		{"nonexistent under relative dotdot escape dir", "demo", "references/rel-escape-dir/pwn.md"},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsWriteFile(rr, skillReq(http.MethodPut, tc.skill, tc.file, map[string]string{"content": "OVERWRITTEN"}))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("fsWriteFile(%q, %q) = %d (%s), want 400", tc.skill, tc.file, rr.Code, rr.Body.String())
			}
			assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
		})
	}

	if got, _ := os.ReadFile(f.outsideSecret); !strings.Contains(string(got), "TOP_SECRET") {
		t.Fatalf("outside secret modified: %q", got)
	}
	for _, untouched := range []string{
		filepath.Join(f.outside, "missing.md"),
		filepath.Join(f.outsideDir, "newsub", "pwn.md"),
		filepath.Join(f.outsideDir, "pwn.md"),
	} {
		if _, err := os.Lstat(untouched); !os.IsNotExist(err) {
			t.Fatalf("outside path should not exist: %s", untouched)
		}
	}

	t.Run("allow_inside_file_symlink", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.fsWriteFile(rr, skillReq(http.MethodPut, "demo", "in-file-rel.md", map[string]string{"content": "UPDATED_SKILL"}))
		if rr.Code != http.StatusOK {
			t.Fatalf("fsWriteFile(in-file-rel.md) = %d (%s), want 200", rr.Code, rr.Body.String())
		}
		if got, _ := os.ReadFile(filepath.Join(f.skillRoot, "SKILL.md")); string(got) != "UPDATED_SKILL" {
			t.Fatalf("SKILL.md = %q, want UPDATED_SKILL", got)
		}
	})
	t.Run("allow_nonexistent_under_inside_symlink_parent", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.fsWriteFile(rr, skillReq(http.MethodPut, "demo", "in-dir-rel/fresh/note.md", map[string]string{"content": "NEW_NOTE"}))
		if rr.Code != http.StatusOK {
			t.Fatalf("fsWriteFile(in-dir-rel/fresh/note.md) = %d (%s), want 200", rr.Code, rr.Body.String())
		}
		if got, _ := os.ReadFile(filepath.Join(f.skillRoot, "references", "fresh", "note.md")); string(got) != "NEW_NOTE" {
			t.Fatalf("note.md = %q, want NEW_NOTE", got)
		}
	})
}

func TestSkillCreateDirSymlinkConfinement(t *testing.T) {
	f := newSkillFixture(t)
	s := &Server{skillDir: f.skillDir}

	rejectCases := []struct {
		name  string
		skill string
		dir   string
	}{
		{"symlink to outside file", "demo", "out-file.md"},
		{"symlink to outside dir", "demo", "out-dir"},
		{"nonexistent dir under outside dir symlink", "demo", "out-dir/escaped/nested"},
		{"escaping skill dir symlink", "evil-skill", "newdir"},
		{"broken symlink outside", "demo", "broken-out.md"},
		{"broken symlink inside", "demo", "broken-in.md"},
		{"symlink loop", "demo", "loop-a"},
		{"dotdot plus symlink in request", "demo", "references/../out-dir/newdir"},
		{"relative symlink with dotdot escape", "demo", "references/rel-escape-dir/newdir"},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			req := skillReq(http.MethodPost, tc.skill, "", map[string]string{"path": tc.dir})
			rr := httptest.NewRecorder()
			s.fsCreateDir(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("fsCreateDir(%q, %q) = %d (%s), want 400", tc.skill, tc.dir, rr.Code, rr.Body.String())
			}
			assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
		})
	}

	for _, untouched := range []string{
		filepath.Join(f.outsideDir, "escaped"),
		filepath.Join(f.outsideDir, "newdir"),
		filepath.Join(f.outside, "missing.md"),
	} {
		if _, err := os.Lstat(untouched); !os.IsNotExist(err) {
			t.Fatalf("outside dir should not have been created: %s", untouched)
		}
	}

	t.Run("allow_nonexistent_dir_under_inside_symlink_parent", func(t *testing.T) {
		req := skillReq(http.MethodPost, "demo", "", map[string]string{"path": "in-dir-rel/sub/deep"})
		rr := httptest.NewRecorder()
		s.fsCreateDir(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("fsCreateDir(in-dir-rel/sub/deep) = %d (%s), want 201", rr.Code, rr.Body.String())
		}
		if fi, err := os.Stat(filepath.Join(f.skillRoot, "references", "sub", "deep")); err != nil || !fi.IsDir() {
			t.Fatalf("expected dir created inside skill: err=%v", err)
		}
	})
}

func TestSkillDeleteAndMetaAndListSymlinkConfinement(t *testing.T) {
	f := newSkillFixture(t)
	s := &Server{skillDir: f.skillDir}

	// fsDeletePath rejections
	for _, tc := range []struct{ name, skill, file string }{
		{"outside file", "demo", "out-file.md"},
		{"outside dir", "demo", "out-dir"},
		{"child of outside dir", "demo", "out-dir/secret.txt"},
		{"broken outside", "demo", "broken-out.md"},
		{"broken inside", "demo", "broken-in.md"},
		{"loop", "demo", "loop-a"},
		{"dotdot plus symlink", "demo", "references/../out-file.md"},
		{"relative dotdot escape", "demo", "references/rel-escape-file.md"},
		{"escaping skill dir", "evil-skill", "secret.txt"},
	} {
		t.Run("delete_reject_"+tc.name, func(t *testing.T) {
			rr := httptest.NewRecorder()
			s.fsDeletePath(rr, skillReq(http.MethodDelete, tc.skill, tc.file, nil))
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("fsDeletePath(%q, %q) = %d (%s), want 400", tc.skill, tc.file, rr.Code, rr.Body.String())
			}
			assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
		})
	}
	if _, err := os.Stat(f.outsideSecret); err != nil {
		t.Fatalf("outside secret deleted: %v", err)
	}

	// fsDeletePath on inside symlink removes symlink and preserves target.
	t.Run("delete_allow_inside_symlink", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.fsDeletePath(rr, skillReq(http.MethodDelete, "demo", "in-file-rel.md", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("fsDeletePath(in-file-rel.md) = %d (%s), want 200", rr.Code, rr.Body.String())
		}
		if _, err := os.Lstat(filepath.Join(f.skillRoot, "in-file-rel.md")); !os.IsNotExist(err) {
			t.Fatalf("in-file-rel.md should be removed")
		}
		if _, err := os.Stat(filepath.Join(f.skillRoot, "SKILL.md")); err != nil {
			t.Fatalf("SKILL.md target should be preserved: %v", err)
		}
	})

	// fsListFiles rejects escaping skill dir symlink and allows inside alias.
	t.Run("list_files_reject_escaping_skill_dir", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.fsListFiles(rr, skillReq(http.MethodGet, "evil-skill", "", nil))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("fsListFiles(evil-skill) = %d (%s), want 400", rr.Code, rr.Body.String())
		}
		assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
	})
	t.Run("list_files_allow_inside_alias", func(t *testing.T) {
		rr := httptest.NewRecorder()
		s.fsListFiles(rr, skillReq(http.MethodGet, "alias-skill", "", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("fsListFiles(alias-skill) = %d (%s), want 200", rr.Code, rr.Body.String())
		}
	})

	// fsUpdateSkillMeta rejects escaping SKILL.md symlink.
	t.Run("update_meta_reject_escaping_skill_md", func(t *testing.T) {
		badSkill := filepath.Join(f.skillDir, "meta-escape")
		if err := os.MkdirAll(badSkill, 0o755); err != nil {
			t.Fatal(err)
		}
		mustSymlink(t, f.outsideSecret, filepath.Join(badSkill, "SKILL.md"))

		desc := "pwned"
		rr := httptest.NewRecorder()
		s.fsUpdateSkillMeta(rr, skillReq(http.MethodPut, "meta-escape", "", map[string]any{"description": desc}))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("fsUpdateSkillMeta(meta-escape) = %d (%s), want 400", rr.Code, rr.Body.String())
		}
		assertNoAbsPathLeak(t, rr.Body.String(), f.skillDir, f.outside)
		if got, _ := os.ReadFile(f.outsideSecret); !strings.Contains(string(got), "TOP_SECRET") {
			t.Fatalf("outside secret overwritten via fsUpdateSkillMeta: %q", got)
		}
	})

	// toolUpdateSkillFile rejects escaping symlinks and allows inside symlinks.
	t.Run("tool_update_skill_file_confinement", func(t *testing.T) {
		tl := s.toolUpdateSkillFile()
		for _, badFile := range []string{"out-file.md", "out-dir/new.md", "broken-out.md", "loop-a", "references/rel-escape-file.md"} {
			in, _ := json.Marshal(map[string]string{"name": "demo", "file": badFile, "content": "EVIL"})
			res, err := tl.Call(context.Background(), in, nil)
			if err != nil {
				t.Fatalf("toolUpdateSkillFile(%q) returned err: %v", badFile, err)
			}
			if !res.IsError {
				t.Fatalf("toolUpdateSkillFile(%q) should fail, got %+v", badFile, res)
			}
			assertNoAbsPathLeak(t, res.Flatten(), f.skillDir, f.outside)
		}
		in, _ := json.Marshal(map[string]string{"name": "demo", "file": "in-dir-rel/tool-ok.md", "content": "TOOL_OK"})
		res, err := tl.Call(context.Background(), in, nil)
		if err != nil || res.IsError {
			t.Fatalf("toolUpdateSkillFile(in-dir-rel/tool-ok.md) failed: err=%v res=%+v", err, res)
		}
		if got, _ := os.ReadFile(filepath.Join(f.skillRoot, "references", "tool-ok.md")); string(got) != "TOOL_OK" {
			t.Fatalf("tool-ok.md = %q, want TOOL_OK", got)
		}
	})
}

func TestSkillLoaderSymlinkConfinement(t *testing.T) {
	base := t.TempDir()
	skillDir := filepath.Join(base, "skills")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideMD := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(outsideMD, []byte("---\nname: leaked\ndescription: secret desc\n---\nSECRET_INSTRUCTIONS\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular skill.
	goodDir := filepath.Join(skillDir, "good-skill")
	if err := os.MkdirAll(goodDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "SKILL.md"), []byte("---\nname: good-skill\ndescription: ok\n---\nGOOD_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Skill whose SKILL.md is an in-skill symlink staying inside its directory.
	inLinkDir := filepath.Join(skillDir, "inlink-skill")
	if err := os.MkdirAll(inLinkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inLinkDir, "real.md"), []byte("---\nname: inlink-skill\ndescription: inside link\n---\nINLINK_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "real.md", filepath.Join(inLinkDir, "SKILL.md"))

	// 3. Skill whose SKILL.md is a symlink pointing outside skillDir.
	evilDir := filepath.Join(skillDir, "evil-skill")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideMD, filepath.Join(evilDir, "SKILL.md"))

	// 4. Skill whose SKILL.md is a relative ".." symlink escaping outside skillDir.
	relEscapeDir := filepath.Join(skillDir, "rel-escape-skill")
	if err := os.MkdirAll(relEscapeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join("..", "..", "outside", "secret.md"), filepath.Join(relEscapeDir, "SKILL.md"))

	// 5. Skill whose SKILL.md is a broken symlink.
	brokenDir := filepath.Join(skillDir, "broken-skill")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(outside, "missing.md"), filepath.Join(brokenDir, "SKILL.md"))

	// 6. Skill whose SKILL.md is a symlink loop.
	loopDir := filepath.Join(skillDir, "loop-skill")
	if err := os.MkdirAll(loopDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "loop-b.md", filepath.Join(loopDir, "SKILL.md"))
	mustSymlink(t, "SKILL.md", filepath.Join(loopDir, "loop-b.md"))

	// 7. Bare .md symlink at top level pointing outside.
	mustSymlink(t, outsideMD, filepath.Join(skillDir, "bare-evil.md"))

	reg, err := loadSkillsConfined(skillDir)
	if err != nil {
		t.Fatalf("loadSkillsConfined: %v", err)
	}

	// Valid skills (regular + in-skill symlink) must still load with original Dir restored.
	good, ok := reg.Get("good-skill")
	if !ok || !strings.Contains(good.Instructions, "GOOD_BODY") {
		t.Fatalf("good-skill not loaded properly: ok=%v skill=%+v", ok, good)
	}
	if good.Dir != goodDir {
		t.Fatalf("good-skill Dir = %q, want %q", good.Dir, goodDir)
	}
	inlink, ok := reg.Get("inlink-skill")
	if !ok || !strings.Contains(inlink.Instructions, "INLINK_BODY") {
		t.Fatalf("inlink-skill not loaded properly: ok=%v skill=%+v", ok, inlink)
	}
	if inlink.Dir != inLinkDir {
		t.Fatalf("inlink-skill Dir = %q, want %q", inlink.Dir, inLinkDir)
	}

	// Escaping, broken, and looping skills must NOT be loaded.
	for _, sk := range reg.List() {
		if strings.Contains(sk.Instructions, "SECRET_INSTRUCTIONS") || sk.Name == "leaked" || sk.Name == "evil-skill" || sk.Name == "rel-escape-skill" || sk.Name == "broken-skill" || sk.Name == "loop-skill" || sk.Name == "bare-evil" {
			t.Fatalf("unsafe skill leaked into registry: %+v", sk)
		}
	}

	// fsListSkills must not expose metadata from escaping SKILL.md symlinks.
	s := &Server{skillDir: skillDir, m: &Manager{}}
	req := httptest.NewRequest(http.MethodGet, "/api/skills", nil)
	rr := httptest.NewRecorder()
	s.fsListSkills(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("fsListSkills = %d (%s), want 200", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "secret desc") || strings.Contains(rr.Body.String(), "SECRET_INSTRUCTIONS") {
		t.Fatalf("fsListSkills leaked outside skill metadata: %s", rr.Body.String())
	}
}
