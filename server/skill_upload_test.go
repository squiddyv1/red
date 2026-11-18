package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestValidSkillName(t *testing.T) {
	ok := []string{"web-recon", "a", "nuclei2", "chinese-skill", "port-scan-x", "japanese-skill"}
	bad := []string{
		"", "Web-Recon", "-lead", "trail-", "dou--ble", "has space", "chinese skill",
		"dot.name", "a/b", `a\b`, "..", ".", "chinese/skill", "sk\x00ill", "ba‮d",
		strings.Repeat("a", 65), "1abc", "chinese-skill!",
	}
	for _, n := range ok {
		if !validSkillName(n) {
			t.Errorf("validSkillName(%q) = false, want true", n)
		}
	}
	for _, n := range bad {
		if validSkillName(n) {
			t.Errorf("validSkillName(%q) = true, want false", n)
		}
	}
}

func TestSkillRelPath(t *testing.T) {
	ok := map[string]string{
		"SKILL.md":              "SKILL.md",
		"scripts/run.py":        "scripts/run.py",
		"references/notes.md":   "references/notes.md",
		"references/a b.txt":    "references/a b.txt",
		"./SKILL.md":            "SKILL.md",
		"assets/image-1_v2.png": "assets/image-1_v2.png",
	}
	for in, want := range ok {
		got, msg := skillRelPath(in)
		if msg != "" || got != want {
			t.Errorf("skillRelPath(%q) = (%q, %q), want (%q, \"\")", in, got, msg, want)
		}
	}
	bad := []string{
		"", "../etc/passwd", "a/../../b", "/abs/path", "a//b", `..\..\x`,
		"%2e%2e/x", "a\x00b", "chinese name.md", "ba‮d.md", "a#b.md", "a?b.md",
		"a:b.md", string([]byte{0xd6, 0xd0}) + ".md", // raw GBK bytes: invalid UTF-8
		strings.Repeat("a", maxSkillPathLen+1),
	}
	for _, in := range bad {
		if got, msg := skillRelPath(in); msg == "" {
			t.Errorf("skillRelPath(%q) = (%q, \"\"), want rejection", in, got)
		}
	}
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// zipFile describes one entry for buildZip.
type zipFile struct {
	name    string
	body    string
	method  uint16
	nonUTF8 bool // write the name bytes as-is (GBK zip)
}

func buildZip(t *testing.T, files ...zipFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	zw.RegisterCompressor(zipMethodZstd, zstd.ZipCompressor())
	// Deflate64 has no pure-Go encoder; the body is written as-is just to tag the entry
	// with method 9 — the assertion checks the message given for an unsupported method,
	// nothing is actually decompressed.
	zw.RegisterCompressor(zipMethodDeflate64, func(w io.Writer) (io.WriteCloser, error) {
		return nopWriteCloser{w}, nil
	})
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: f.method, NonUTF8: f.nonUTF8}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("CreateHeader(%q): %v", f.name, err)
		}
		if _, err := io.WriteString(w, f.body); err != nil {
			t.Fatalf("write %q: %v", f.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

// uploadFile posts raw bytes as the "file" part with an explicit part content type
// and returns the response.
func uploadFile(t *testing.T, skillDir, fieldFilename, contentType string, data []byte) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return uploadFileTo(t, skillDir, "/api/skills/upload", fieldFilename, contentType, data)
}

// uploadFileTo is uploadFile with an explicit request target (for query strings).
func uploadFileTo(t *testing.T, skillDir, target, fieldFilename, contentType string, data []byte) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{
		"name":     "file",
		"filename": fieldFilename,
	}))
	if contentType != "" {
		h.Set("Content-Type", contentType)
	}
	fw, err := mw.CreatePart(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	mw.Close()

	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()
	(&Server{skillDir: skillDir}).fsUploadSkill(rr, req)

	var out map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &out)
	return rr, out
}

// uploadZip posts raw zip bytes to fsUploadSkill and returns the response.
func uploadZip(t *testing.T, skillDir string, filename string, data []byte) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	return uploadFile(t, skillDir, filename, "", data)
}

const zhSkillMD = "---\nname: chinese-skill\ndescription: test\n---\nbody\n"

// A zstd-compressed archive (an optional WinZip compression method) used to blow up with
// "zip: unsupported compression"; it now installs like any Deflate archive.
func TestUploadSkillZstdAndChineseNames(t *testing.T) {
	dir := t.TempDir()
	data := buildZip(t,
		zipFile{name: "chinese-skill/SKILL.md", body: zhSkillMD, method: zipMethodZstd},
		zipFile{name: "chinese-skill/references/notes doc.md", body: "reference", method: zipMethodZstd},
		zipFile{name: "chinese-skill/scripts/run.py", body: "print(1)", method: zip.Deflate},
	)
	rr, out := uploadZip(t, dir, "chinese-skill.zip", data)
	if rr.Code != 201 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "chinese-skill" {
		t.Fatalf("name = %v, want chinese-skill", out["name"])
	}
	for _, rel := range []string{"SKILL.md", "references/notes doc.md", "scripts/run.py"} {
		if _, err := os.Stat(filepath.Join(dir, "chinese-skill", rel)); err != nil {
			t.Errorf("missing extracted file %q: %v", rel, err)
		}
	}
}

// GBK-named entries (7-Zip / Explorer on Chinese Windows) must be decoded rather
// than rejected as invalid UTF-8 paths.
func TestUploadSkillGBKNames(t *testing.T) {
	gbk := func(s string) string {
		b, err := simplifiedchinese.GBK.NewEncoder().String(s)
		if err != nil {
			t.Fatalf("gbk encode %q: %v", s, err)
		}
		return b
	}
	dir := t.TempDir()
	data := buildZip(t,
		zipFile{name: gbk("chinese-skill/SKILL.md"), body: zhSkillMD, method: zip.Deflate, nonUTF8: true},
		zipFile{name: gbk("chinese-skill/reference-materials.md"), body: "content", method: zip.Deflate, nonUTF8: true},
	)
	rr, out := uploadZip(t, dir, "skill.zip", data)
	if rr.Code != 201 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "chinese-skill" {
		t.Fatalf("name = %v, want chinese-skill", out["name"])
	}
	if _, err := os.Stat(filepath.Join(dir, "chinese-skill", "reference-materials.md")); err != nil {
		t.Errorf("GBK-named entry not extracted: %v", err)
	}
}

// An archive we genuinely cannot decode should name the method in the error instead of
// surfacing "zip: unsupported compression algorithm".
func TestUploadSkillUnsupportedMethod(t *testing.T) {
	data := buildZip(t,
		zipFile{name: "demo/SKILL.md", body: "---\nname: demo\n---\n", method: zipMethodDeflate64},
	)
	rr, out := uploadZip(t, t.TempDir(), "demo.zip", data)
	if rr.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "Deflate64") || !strings.Contains(msg, "unsupported compression method") {
		t.Fatalf("error = %q, want a message naming Deflate64", msg)
	}
}

func TestUploadSkillEncrypted(t *testing.T) {
	data := buildZip(t, zipFile{name: "demo/SKILL.md", body: "---\nname: demo\n---\n", method: zip.Deflate})
	// flip the "encrypted" general-purpose flag bit in the local file header
	// (offset 6) and in the central directory copy (offset 8).
	local := bytes.Index(data, []byte("PK\x03\x04"))
	central := bytes.Index(data, []byte("PK\x01\x02"))
	if local < 0 || central < 0 {
		t.Fatal("could not locate zip headers")
	}
	data[local+6] |= 1
	data[central+8] |= 1

	rr, out := uploadZip(t, t.TempDir(), "demo.zip", data)
	if rr.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "archive is encrypted") {
		t.Fatalf("error = %q, want an encryption hint", msg)
	}
}

// Zip-slip must still be refused now that the path check accepts Unicode.
func TestUploadSkillRejectsTraversal(t *testing.T) {
	data := buildZip(t,
		zipFile{name: "demo/SKILL.md", body: "---\nname: demo\n---\n", method: zip.Deflate},
		zipFile{name: "demo/../../evil.sh", body: "rm -rf /", method: zip.Deflate},
	)
	dir := t.TempDir()
	rr, out := uploadZip(t, dir, "demo.zip", data)
	if rr.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "illegal path") {
		t.Fatalf("error = %q, want an illegal-path error", msg)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("upload left files behind: %v", entries)
	}
}

func TestSkillNameFromFrontmatterQuoted(t *testing.T) {
	got := skillNameFromFrontmatter([]byte("---\nname: \"chinese-skill\"\ndescription: x\n---\n"))
	if got != "chinese-skill" {
		t.Fatalf("name = %q, want chinese-skill", got)
	}
}

func TestSkillDescriptionFromFrontmatter(t *testing.T) {
	got := skillDescriptionFromFrontmatter([]byte("---\nname: x\ndescription: \"does things\"\n---\nbody\n"))
	if got != "does things" {
		t.Fatalf("description = %q, want \"does things\"", got)
	}
	if got := skillDescriptionFromFrontmatter([]byte("---\nname: x\n---\n")); got != "" {
		t.Fatalf("description = %q, want empty", got)
	}
}

func TestUploadSkillMarkdownHappyPath(t *testing.T) {
	dir := t.TempDir()
	md := []byte("---\nname: md-skill\ndescription: A markdown skill\n---\n# body\n")
	rr, out := uploadFile(t, dir, "ignored.zip", "text/markdown; charset=utf-8", md)
	if rr.Code != 200 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "md-skill" || out["dir"] != "skills/md-skill" ||
		out["description"] != "A markdown skill" || out["overwritten"] != false {
		t.Fatalf("unexpected response: %v", out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "md-skill", "SKILL.md"))
	if err != nil {
		t.Fatalf("read installed SKILL.md: %v", err)
	}
	if !bytes.Equal(got, md) {
		t.Fatalf("installed content = %q, want %q", got, md)
	}
}

func TestUploadSkillMarkdownCollision(t *testing.T) {
	dir := t.TempDir()
	md := []byte("---\nname: dup-skill\n---\nbody\n")
	if rr, _ := uploadFile(t, dir, "dup.md", "", md); rr.Code != 200 {
		t.Fatalf("first upload status = %d, body = %s", rr.Code, rr.Body)
	}
	rr, out := uploadFile(t, dir, "dup.md", "", md)
	if rr.Code != 409 {
		t.Fatalf("status = %d, want 409 (body %s)", rr.Code, rr.Body)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "already exists") {
		t.Fatalf("error = %q, want an already-exists message", msg)
	}
}

func TestUploadSkillMarkdownOverwrite(t *testing.T) {
	dir := t.TempDir()
	first := []byte("---\nname: over-skill\n---\nfirst\n")
	second := []byte("---\nname: over-skill\n---\nsecond\n")
	if rr, _ := uploadFile(t, dir, "over.md", "", first); rr.Code != 200 {
		t.Fatalf("first upload status = %d, body = %s", rr.Code, rr.Body)
	}
	rr, out := uploadFileTo(t, dir, "/api/skills/upload?overwrite=true", "over.md", "", second)
	if rr.Code != 200 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["overwritten"] != true {
		t.Fatalf("overwritten = %v, want true", out["overwritten"])
	}
	got, err := os.ReadFile(filepath.Join(dir, "over-skill", "SKILL.md"))
	if err != nil {
		t.Fatalf("read installed SKILL.md: %v", err)
	}
	if !bytes.Equal(got, second) {
		t.Fatalf("content = %q, want the replacement %q", got, second)
	}
}

func TestUploadSkillMarkdownInvalidName(t *testing.T) {
	cases := map[string]string{
		"space.md":     "---\nname: Bad Name\n---\n",
		"traversal.md": "---\nname: ../evil\n---\n",
		"uppercase.md": "---\nname: BadName\n---\n",
		"Bad Name.md":  "# no frontmatter, bad filename stem\n",
	}
	for file, body := range cases {
		dir := t.TempDir()
		rr, _ := uploadFile(t, dir, file, "", []byte(body))
		if rr.Code != 400 {
			t.Errorf("%s: status = %d, want 400 (body %s)", file, rr.Code, rr.Body)
			continue
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: upload left files behind: %v", file, entries)
		}
	}
}

func TestUploadSkillMarkdownFilenameFallback(t *testing.T) {
	dir := t.TempDir()
	md := []byte("# no frontmatter\n")
	rr, out := uploadFile(t, dir, "web-recon.md", "", md)
	if rr.Code != 200 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "web-recon" || out["dir"] != "skills/web-recon" || out["description"] != "" {
		t.Fatalf("unexpected response: %v", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "web-recon", "SKILL.md")); err != nil {
		t.Fatalf("missing installed SKILL.md: %v", err)
	}

	dir2 := t.TempDir()
	rr, out = uploadFile(t, dir2, "port-scan.markdown", "", md)
	if rr.Code != 200 {
		t.Fatalf(".markdown status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "port-scan" {
		t.Fatalf("name = %v, want port-scan", out["name"])
	}
}

func TestUploadSkillMarkdownOversized(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("a"), maxSkillMDBytes+1)
	rr, out := uploadFile(t, dir, "big.md", "", big)
	if rr.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "too large") {
		t.Fatalf("error = %q, want a size-limit message", msg)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("upload left files behind: %v", entries)
	}
}

// A markdown file is recognised by its part content type even without a .md suffix.
func TestUploadSkillMarkdownContentType(t *testing.T) {
	dir := t.TempDir()
	md := []byte("---\nname: typed-skill\n---\nbody\n")
	rr, out := uploadFile(t, dir, "skill.txt", "text/markdown", md)
	if rr.Code != 200 {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body)
	}
	if out["name"] != "typed-skill" {
		t.Fatalf("name = %v, want typed-skill", out["name"])
	}
	if _, err := os.Stat(filepath.Join(dir, "typed-skill", "SKILL.md")); err != nil {
		t.Fatalf("missing installed SKILL.md: %v", err)
	}
}

func TestUploadSkillMarkdownFilenameTraversal(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "skills")
	rr, _ := uploadFile(t, dir, "../../evil.md", "", []byte("---\nname: evil\n---\n"))
	if rr.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", rr.Code, rr.Body)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("upload left files behind: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(parent, "evil")); err == nil {
		t.Fatal("upload escaped the skill directory")
	}
	if _, err := os.Stat(filepath.Join(parent, "evil.md")); err == nil {
		t.Fatal("upload wrote outside the skill directory")
	}
}
