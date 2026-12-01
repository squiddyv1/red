package server

import (
	"archive/zip"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
)

// ---------- skills (filesystem) ----------

// validSkillName checks the agentskills.io name constraints, widened so a skill can
// also be named in Chinese (or any other script): ASCII must stay lowercase
// alphanumeric + hyphens, while non-ASCII letters/digits are accepted as-is.
// 1-64 runes, must start with a letter, no leading/trailing/consecutive hyphens.
// The name doubles as a directory name under skillDir, so nothing that could carry a
// path (separators, dots, spaces, control characters) is allowed through.
func validSkillName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	rs := []rune(name)
	if len(rs) > 64 {
		return false
	}
	isLetter := func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r > unicode.MaxASCII && unicode.IsLetter(r))
	}
	if !isLetter(rs[0]) || rs[len(rs)-1] == '-' {
		return false
	}
	for _, r := range rs {
		switch {
		case isLetter(r), r >= '0' && r <= '9', r == '-':
		case r > unicode.MaxASCII && unicode.IsDigit(r):
		default:
			return false
		}
	}
	return !strings.Contains(name, "--")
}

type skillFileNode struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	License       string   `json:"license,omitempty"`
	Compatibility string   `json:"compatibility,omitempty"`
	MCPs          []string `json:"mcps,omitempty"`
	Files         []string `json:"files"`
	// Usage ledger (db/skill_usage.go). Calls is 0 and LastUsed nil for a skill that
	// was never invoked — the ledger only has rows for skills agents actually loaded.
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"usage_agents"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

func (s *Server) fsListSkills(w http.ResponseWriter, r *http.Request) {
	_ = os.MkdirAll(s.skillDir, 0o755)
	allReg, _ := loadSkillsConfined(s.skillDir)
	metaByDir := map[string]skill.Skill{}
	if allReg != nil {
		for _, sk := range allReg.List() {
			if sk.Dir != "" {
				metaByDir[filepath.Base(sk.Dir)] = sk
			}
		}
	}
	entries, err := os.ReadDir(s.skillDir)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	// Usage is best-effort decoration: a ledger read failure leaves the counts at
	// zero rather than failing the skill list itself.
	statBySkill := map[string]db.SkillStat{}
	if s.m.pg != nil {
		stats, err := s.m.pg.SkillStats()
		if err != nil {
			log.Printf("[skills] failed to read call stats: %v", err)
		}
		for _, st := range stats {
			statBySkill[st.Skill] = st
		}
	}
	nodes := []skillFileNode{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dirName := e.Name()
		node := skillFileNode{Name: dirName, Agents: []string{}}
		if st, ok := statBySkill[dirName]; ok {
			node.Calls, node.Tasks, node.Agents, node.LastUsed = st.Calls, st.Tasks, st.Agents, st.LastUsed
		}
		if meta, ok := metaByDir[dirName]; ok {
			node.Description = meta.Description
			node.License = meta.License
			node.Compatibility = meta.Compatibility
			node.MCPs = meta.MCPs
		}
		node.Files, _ = walkSkillFiles(filepath.Join(s.skillDir, dirName))
		if node.Files == nil {
			node.Files = []string{}
		}
		nodes = append(nodes, node)
	}
	writeJSON(w, 200, map[string]any{"skills": nodes})
}

// fsSkillUsage returns one skill's recent invocations, newest first (detail panel).
func (s *Server) fsSkillUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "illegal skill name")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	calls, err := pg.RecentSkillCalls(name, limit)
	if err != nil {
		log.Printf("[skills] recent calls for %s: %v", name, err)
		writeErr(w, 500, "failed to load skill usage")
		return
	}
	writeJSON(w, 200, map[string]any{"calls": calls})
}

// fsMissingSkills lists skill names agents asked for that do not exist — the gap
// list, i.e. which procedures are worth writing next.
func (s *Server) fsMissingSkills(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	missing, err := pg.MissingSkillStats(limit)
	if err != nil {
		log.Printf("[skills] missing skills: %v", err)
		writeErr(w, 500, "failed to load missing skills")
		return
	}
	writeJSON(w, 200, map[string]any{"missing": missing})
}

// cleanStrs trims each string and drops empties.
func cleanStrs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (s *Server) fsCreateSkill(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name          string   `json:"name"`
		Description   string   `json:"description"`   // required per agentskills.io spec
		License       string   `json:"license"`       // optional
		Compatibility string   `json:"compatibility"` // optional
		MCPs          []string `json:"mcps"`          // optional; MCP servers this skill unlocks
		Instructions  string   `json:"instructions"`  // optional; scaffolded if empty
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !validSkillName(body.Name) {
		writeErr(w, 400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens")
		return
	}
	if strings.TrimSpace(body.Description) == "" {
		writeErr(w, 400, "description is required")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, body.Name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if dirCP.exists {
		writeErr(w, 409, "skill already exists")
		return
	}
	skillPath := filepath.Join(s.skillDir, body.Name)
	if err := os.MkdirAll(skillPath, 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	// Build a spec-compliant SKILL.md (agentskills.io format):
	//   YAML frontmatter: name (required), description (required),
	//                     license, compatibility (optional)
	//   Markdown body:    step-by-step instructions
	var sb strings.Builder
	sb.WriteString("---\n")
	fmt.Fprintf(&sb, "name: %s\n", yamlScalar(body.Name))
	fmt.Fprintf(&sb, "description: %s\n", yamlScalar(body.Description))
	if body.License != "" {
		fmt.Fprintf(&sb, "license: %s\n", yamlScalar(body.License))
	}
	if body.Compatibility != "" {
		fmt.Fprintf(&sb, "compatibility: %s\n", yamlScalar(body.Compatibility))
	}
	// mcps: MCP servers this skill unlocks on load (skill-gated deferred tools).
	if mcps := cleanStrs(body.MCPs); len(mcps) > 0 {
		quoted := make([]string, len(mcps))
		for i, m := range mcps {
			quoted[i] = yamlScalar(m)
		}
		fmt.Fprintf(&sb, "mcps: %s\n", strings.Join(quoted, ", "))
	}
	sb.WriteString("---\n")
	if strings.TrimSpace(body.Instructions) != "" {
		sb.WriteString(body.Instructions)
	} else {
		// scaffold a minimal Markdown body so the file is immediately useful
		fmt.Fprintf(&sb, "## %s\n\n", body.Name)
		sb.WriteString("<!-- Describe step-by-step instructions in Markdown. -->\n\n")
		sb.WriteString("1. \n2. \n3. \n")
	}
	if err := os.WriteFile(filepath.Join(skillPath, "SKILL.md"), []byte(sb.String()), 0o644); err != nil {
		_ = os.RemoveAll(skillPath)
		writeErr(w, 500, safeFSErr(err))
		return
	}
	// Verify with the real parser: a description containing ": " (or any value that
	// is not plain-safe YAML) used to break the whole frontmatter silently, leaving
	// a skill whose fields were all empty and whose name came from the directory.
	if err := verifySkillFile(skillPath, body.Name, cleanStrs(body.MCPs)); err != nil {
		_ = os.RemoveAll(skillPath)
		writeErr(w, 400, "generated SKILL.md does not round-trip through the skill parser: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": body.Name})
}

// fsUpdateSkillMeta rewrites the SKILL.md frontmatter fields that are safe to
// change without touching the instruction body: mcps, license, compatibility,
// description. Only fields present in the request body are updated; omitted
// fields are left as-is (the whole frontmatter is reconstructed from the
// parsed values, so the write is a clean replace, not a line-patch).
func (s *Server) fsUpdateSkillMeta(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	var body struct {
		MCPs          *[]string `json:"mcps"`
		Description   *string   `json:"description"`
		License       *string   `json:"license"`
		Compatibility *string   `json:"compatibility"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, "SKILL.md")
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists || !cp.exists {
		writeErr(w, 404, "skill not found")
		return
	}
	raw, err := os.ReadFile(cp.realPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "skill not found")
			return
		}
		writeErr(w, 500, safeFSErr(err))
		return
	}
	updated, err := rewriteSkillFrontmatter(raw, body.MCPs, body.Description, body.License, body.Compatibility)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := os.WriteFile(cp.realPath, updated, 0o644); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// skillNameFromFrontmatter extracts the `name:` value from a SKILL.md's YAML
// frontmatter (the block between the first two `---` lines). "" if absent.
func skillNameFromFrontmatter(md []byte) string {
	return skillFrontmatterValue(md, "name")
}

// skillDescriptionFromFrontmatter extracts the `description:` value from a SKILL.md's
// YAML frontmatter. "" if absent.
func skillDescriptionFromFrontmatter(md []byte) string {
	return skillFrontmatterValue(md, "description")
}

// skillFrontmatterValue returns the first value of key in the YAML frontmatter
// (the block between the first two `---` lines), with surrounding quotes trimmed.
func skillFrontmatterValue(md []byte, key string) string {
	prefix := key + ":"
	lines := strings.Split(string(md), "\n")
	inFM := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "---" {
			if !inFM {
				inFM = true
				continue
			}
			break // end of frontmatter
		}
		if inFM && strings.HasPrefix(t, prefix) {
			v := strings.TrimSpace(strings.TrimPrefix(t, prefix))
			return strings.Trim(v, `"'`) // a quoted Chinese name is accepted too
		}
	}
	return ""
}

// isSingleSkillMarkdownFilename reports whether an upload should be installed as a
// standalone SKILL.md instead of a zip: filename extension .md/.markdown (any case),
// or a text/markdown part content type (charset and other parameters ignored).
func isSingleSkillMarkdownFilename(filename, contentType string) bool {
	base := path.Base(strings.ReplaceAll(filename, `\`, "/"))
	switch strings.ToLower(path.Ext(base)) {
	case ".md", ".markdown":
		return true
	}
	mt := contentType
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = mt[:i]
	}
	return strings.EqualFold(strings.TrimSpace(mt), "text/markdown")
}

// uploadFilename returns the original filename from the part's Content-Disposition.
// net/http's multipart parser already applies filepath.Base to FileHeader.Filename,
// so the raw header is the only place a ".." traversal attempt is still visible.
func uploadFilename(hdr *multipart.FileHeader) string {
	if cd := hdr.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil && params["filename"] != "" {
			return params["filename"]
		}
	}
	return hdr.Filename
}

// skillMDBaseName strips any directory components from an uploaded markdown filename.
// A name carrying ".." components is refused outright rather than silently rebased.
func skillMDBaseName(filename string) (string, string) {
	slashed := strings.ReplaceAll(filename, `\`, "/")
	for _, part := range strings.Split(slashed, "/") {
		if part == ".." {
			return "", "invalid upload filename: path traversal is not allowed"
		}
	}
	base := path.Base(slashed)
	if base == "" || base == "." || base == "/" {
		return "", "invalid upload filename"
	}
	return base, ""
}

// installSingleSkillMD installs a single markdown upload as skills/<name>/SKILL.md.
// The name comes from the frontmatter `name:`, else the filename stem, and must pass
// validSkillName (which refuses separators, dots, spaces and uppercase — the name is
// never sanitised, only rejected). The directory is staged in a temp dir and renamed
// into place so a failure never leaves a half-written skill.
func (s *Server) installSingleSkillMD(w http.ResponseWriter, r *http.Request, md []byte, filename string) {
	if len(md) > maxSkillMDBytes {
		writeErr(w, 400, fmt.Sprintf("SKILL.md is too large (%d bytes); the limit for a single markdown upload is %d MiB", len(md), maxSkillMDBytes>>20))
		return
	}
	base, msg := skillMDBaseName(filename)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	name := skillNameFromFrontmatter(md)
	if name == "" {
		name = strings.TrimSuffix(base, path.Ext(base))
	}
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name (taken from the name field of SKILL.md or the uploaded filename): "+name+
			" (max 64 chars, starts with a letter, only lowercase letters/digits/hyphens or non-ASCII letters such as Chinese, no spaces, dots, or path separators)")
		return
	}
	description := skillDescriptionFromFrontmatter(md)

	skillPath := filepath.Join(s.skillDir, name)
	overwrite := r.URL.Query().Get("overwrite") == "true"
	existed := false
	if _, err := os.Stat(skillPath); err == nil {
		existed = true
		if !overwrite {
			writeErr(w, 409, "skill already exists: "+name+" (retry after confirming if you want to overwrite)")
			return
		}
	}

	if err := os.MkdirAll(s.skillDir, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tmp, err := os.MkdirTemp(s.skillDir, ".upload-*")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(tmp) // no-op after a successful rename

	if err := os.WriteFile(filepath.Join(tmp, "SKILL.md"), md, 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if overwrite {
		_ = os.RemoveAll(skillPath)
	}
	if err := os.Rename(tmp, skillPath); err != nil {
		writeErr(w, 500, "installation failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"name":        name,
		"dir":         "skills/" + name,
		"description": description,
		"overwritten": existed,
	})
}

// fsUploadSkill installs a skill from an uploaded .zip, or a single markdown file
// (.md/.markdown or text/markdown) which becomes skills/<name>/SKILL.md. Archives
// must contain a SKILL.md (at the root or under a single top-level dir); the skill
// name is taken from that file's `name:` frontmatter (falling back to the top dir /
// zip name). Zip-slip is defeated by validating every entry path with skillRelPath,
// and a set of size/count caps guard against zip bombs. POST ?overwrite=true
// replaces an existing skill of the same name.
func (s *Server) fsUploadSkill(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSkillZipBytes)
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "missing upload file (form field file) or size limit exceeded")
		return
	}
	defer file.Close()
	buf, err := io.ReadAll(file)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if isSingleSkillMarkdownFilename(hdr.Filename, hdr.Header.Get("Content-Type")) {
		s.installSingleSkillMD(w, r, buf, uploadFilename(hdr))
		return
	}
	zr, err := newSkillZipReader(buf)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// entries carry UTF-8-decoded names (GBK archives can be read too) and exclude archiver junk.
	entriesAll := skillZipEntries(zr)
	if err := checkSkillZipMethods(entriesAll); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	// locate the shallowest SKILL.md → its directory is the skill root inside the zip.
	var skillMD *skillZipEntry
	for i := range entriesAll {
		e := &entriesAll[i]
		if path.Base(e.name) != "SKILL.md" {
			continue
		}
		if skillMD == nil || strings.Count(e.name, "/") < strings.Count(skillMD.name, "/") {
			skillMD = e
		}
	}
	if skillMD == nil {
		writeErr(w, 400, "SKILL.md not found in the archive")
		return
	}
	root := path.Dir(skillMD.name) // "." when SKILL.md is at the zip root
	prefix := ""
	if root != "." {
		prefix = root + "/"
	}

	// derive + validate the skill name from the SKILL.md frontmatter.
	md, err := readZipEntry(skillMD.f)
	if err != nil {
		writeErr(w, 400, "failed to read SKILL.md: "+err.Error())
		return
	}
	name := skillNameFromFrontmatter(md)
	if name == "" && prefix != "" {
		name = path.Base(strings.TrimSuffix(prefix, "/"))
	}
	if name == "" {
		base := path.Base(filepath.ToSlash(hdr.Filename))
		name = strings.TrimSuffix(base, path.Ext(base))
	}
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name (taken from the name field of SKILL.md): "+name+
			"(max 64 chars, starts with a letter, only lowercase letters/digits/hyphens or non-ASCII letters such as Chinese, no spaces, dots, or path separators)")
		return
	}

	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	skillPath := filepath.Join(s.skillDir, name)
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if dirCP.exists && !overwrite {
		writeErr(w, 409, "skill already exists: "+name+" (retry after confirming if you want to overwrite)")
		return
	}

	// extract into a temp dir first, then atomically swap in — a bad entry aborts
	// the whole upload without leaving a half-written skill.
	_ = os.MkdirAll(s.skillDir, 0o755)
	tmp, err := os.MkdirTemp(s.skillDir, ".upload-*")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(tmp) // no-op after a successful rename

	var total int64
	entries := 0
	for _, e := range entriesAll {
		f := e.f
		// only files under the skill root; skip anything outside it.
		if prefix != "" && !strings.HasPrefix(e.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(e.name, prefix)
		if rel == "" {
			continue
		}
		clean, msg := skillRelPath(rel)
		if msg != "" {
			writeErr(w, 400, "archive contains an illegal path "+e.name+": "+msg)
			return
		}
		if entries++; entries > maxSkillEntries {
			writeErr(w, 400, "too many files in the archive")
			return
		}
		if f.UncompressedSize64 > maxSkillFileBytes {
			writeErr(w, 400, "file too large: "+rel)
			return
		}
		dst := filepath.Join(tmp, clean)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		rc, err := f.Open()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			writeErr(w, 500, err.Error())
			return
		}
		n, err := io.Copy(out, io.LimitReader(rc, maxSkillFileBytes+1))
		out.Close()
		rc.Close()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		total += n
		if total > maxSkillTotalBytes {
			writeErr(w, 400, "archive too large after extraction")
			return
		}
	}
	if _, err := os.Stat(filepath.Join(tmp, "SKILL.md")); err != nil {
		writeErr(w, 400, "SKILL.md missing after extraction")
		return
	}

	if overwrite {
		_ = os.RemoveAll(skillPath)
	}
	if err := os.Rename(tmp, skillPath); err != nil {
		writeErr(w, 500, "installation failed: "+err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": name, "files": entries})
}

// readZipEntry reads a single entry's bytes (capped). Takes the *zip.File rather than
// a name because zr.Open rejects names that aren't valid UTF-8 (GBK-named archives).
func readZipEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxSkillFileBytes))
}

func (s *Server) fsDeleteSkill(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := pg.DeleteSkillVisibility(name); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if dirCP.exists {
		if err := os.RemoveAll(dirCP.entryPath); err != nil {
			writeErr(w, 500, safeFSErr(err))
			return
		}
	}
	writeJSON(w, 200, map[string]any{"deleted": name})
}

func (s *Server) fsListFiles(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	dirCP, err := resolveSkillDir(s.skillDir, name)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !dirCP.exists {
		writeErr(w, 404, "skill not found")
		return
	}
	fi, err := os.Stat(dirCP.realPath)
	if err != nil || !fi.IsDir() {
		writeErr(w, 404, "skill not found")
		return
	}
	files, err := walkSkillFiles(dirCP.realPath)
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if files == nil {
		files = []string{}
	}
	writeJSON(w, 200, map[string]any{"files": files})
}

func (s *Server) fsReadFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	file, errMsg := skillRelPath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, file)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists || !cp.exists {
		writeErr(w, 404, "file not found")
		return
	}
	data, err := os.ReadFile(cp.realPath)
	if os.IsNotExist(err) {
		writeErr(w, 404, "file not found")
		return
	}
	if err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"content": string(data), "file": file})
}

func (s *Server) fsWriteFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	file, errMsg := skillRelPath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, file)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists {
		writeErr(w, 404, "skill not found")
		return
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return
	}
	// create parent subdirectory if needed (e.g. scripts/, references/, assets/)
	if err := os.MkdirAll(filepath.Dir(cp.realPath), 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	if err := os.WriteFile(cp.realPath, []byte(body.Content), 0o644); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) fsCreateDir(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	var body struct {
		Path string `json:"path"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	dir, errMsg := skillRelPath(body.Path)
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, dir)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists {
		writeErr(w, 404, "skill not found")
		return
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := os.MkdirAll(cp.realPath, 0o755); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 201, map[string]any{"dir": dir})
}

func (s *Server) fsDeletePath(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	file, errMsg := skillRelPath(r.PathValue("file"))
	if errMsg != "" {
		writeErr(w, 400, errMsg)
		return
	}
	skillExists, cp, err := resolveSkillFile(s.skillDir, name, file)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return
	}
	if !skillExists || !cp.exists {
		writeErr(w, 404, "not found")
		return
	}
	if cp.realPath == cp.realRoot {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := os.RemoveAll(cp.entryPath); err != nil {
		writeErr(w, 500, safeFSErr(err))
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": file})
}

// registerSkillRoutes registers the skill CRUD and file browser endpoints.
func (s *Server) registerSkillRoutes(mux *http.ServeMux) {
	// Skill CRUD (filesystem)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)   // names of skills that were invoked but do not exist
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // recent invocations of one skill
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
}
