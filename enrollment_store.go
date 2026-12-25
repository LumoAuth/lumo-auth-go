package lumoauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// The stored enrollment of an agent: two files that EnrollAgent writes and
// NewAgent loads. The CLI and the other LumoAuth SDKs read and write the
// same files.
//
//	<home>/agents/<deployment>/<organization>/<profile>.json
//	<home>/agents/<deployment>/<organization>/<profile>.key.pem
//
// <home> is LUMOAUTH_HOME, else ".lumoauth" in the user's home directory.
// <deployment> is the host of the base URL in lower case, with ":<port>"
// written as "_<port>". <organization> is the organization's slug, or "_"
// with a custom domain. The JSON file holds public values only. The key file
// holds the private key as PKCS#8 PEM.

const (
	// DefaultAgentProfile is the profile name of a stored enrollment when
	// neither EnrollOptions.Profile, AgentConfig.Profile nor
	// LUMOAUTH_AGENT_PROFILE names one.
	DefaultAgentProfile = "default"

	storedEnrollmentVersion = 1
	enrollmentDirMode       = 0o700
	enrollmentFileMode      = 0o600
	customDomainOrgDir      = "_"
)

// agentProfilePattern is the form of a profile name.
var agentProfilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// storedEnrollment is the content of <profile>.json. A reader ignores
// members that it does not know.
type storedEnrollment struct {
	Version               int      `json:"version"`
	BaseURL               string   `json:"base_url"`
	OrgID                 *string  `json:"org_id"`
	CustomDomain          *string  `json:"custom_domain"`
	Profile               string   `json:"profile"`
	AgentID               string   `json:"agent_id"`
	ClientID              string   `json:"client_id"`
	Issuer                string   `json:"issuer"`
	TokenEndpoint         string   `json:"token_endpoint"`
	KeyID                 string   `json:"key_id"`
	KeyAlg                string   `json:"key_alg"`
	KeyFile               string   `json:"key_file"`
	Capabilities          []string `json:"capabilities"`
	CanActOnBehalfOfUsers bool     `json:"can_act_on_behalf_of_users"`
	OwnerUserID           string   `json:"owner_user_id"`
	AgentURL              string   `json:"agent_url"`
	EnrolledAt            string   `json:"enrolled_at"`
}

// enrollmentLocation names the two files of one stored enrollment.
type enrollmentLocation struct {
	dir      string
	profile  string
	jsonPath string
	keyPath  string
}

// resolveAgentProfile returns the profile name: the option, else
// LUMOAUTH_AGENT_PROFILE, else "default". A name of another form is a
// *ConfigError.
func resolveAgentProfile(option string) (string, error) {
	profile := firstNonEmpty(option, envValue(EnvAgentProfile), DefaultAgentProfile)
	if !agentProfilePattern.MatchString(profile) {
		return "", configErrorf("the agent profile name %q is not valid: use 1 to 64 letters, digits, dots, hyphens or "+
			"underscores, and start with a letter or a digit", profile)
	}
	return profile, nil
}

// resolveLumoAuthHome returns the directory of LumoAuth's files: the option,
// else LUMOAUTH_HOME, else ".lumoauth" in the user's home directory (the
// user's profile directory on Windows).
func resolveLumoAuthHome(option string) (string, error) {
	if home := firstNonEmpty(option, envValue(EnvHome)); home != "" {
		return filepath.Clean(home), nil
	}
	userHome, err := os.UserHomeDir()
	if err != nil || userHome == "" {
		return "", NewConfigError("the home directory of this user is not known: set LUMOAUTH_HOME to the directory " +
			"that holds the agent's enrollment")
	}
	return filepath.Join(userHome, ".lumoauth"), nil
}

// enrollmentDeployment returns the <deployment> part of the store path for
// a base URL or a custom domain: the host in lower case, with the port
// after an underscore when the URL names one.
func enrollmentDeployment(address string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(address))
	if err != nil || parsed.Hostname() == "" {
		return "", configErrorf("the address %q has no host, so the stored enrollment cannot be found", address)
	}
	deployment := strings.ToLower(parsed.Hostname())
	if port := parsed.Port(); port != "" {
		deployment += "_" + port
	}
	// The value becomes a directory name.
	if strings.ContainsAny(deployment, `/\`) || deployment == "." || deployment == ".." {
		return "", configErrorf("the address %q cannot name a store directory", address)
	}
	return deployment, nil
}

// enrollmentLocationFor returns where the enrollment of one deployment,
// organization and profile is stored. customDomain wins over baseURL and
// orgID, as it does for every request.
func enrollmentLocationFor(home, baseURL, orgID, customDomain, profile string) (enrollmentLocation, error) {
	address, organization := baseURL, orgID
	if customDomain != "" {
		address, organization = customDomain, customDomainOrgDir
	}
	deployment, err := enrollmentDeployment(address)
	if err != nil {
		return enrollmentLocation{}, err
	}
	if organization == "" || strings.ContainsAny(organization, `/\`) || organization == "." || organization == ".." {
		return enrollmentLocation{}, configErrorf("the organization %q cannot name a store directory", organization)
	}
	dir := filepath.Join(home, "agents", deployment, organization)
	return enrollmentLocation{
		dir:      dir,
		profile:  profile,
		jsonPath: filepath.Join(dir, profile+".json"),
		keyPath:  filepath.Join(dir, profile+".key.pem"),
	}, nil
}

// fileExists reports whether a path names something. An error other than
// "not there" counts as existing, so that nothing is written over it.
func fileExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// findStoredEnrollments returns the JSON files of a profile below home:
// in every deployment, or in one when deployment is not "".
func findStoredEnrollments(home, deployment, profile string) []string {
	pattern := "*"
	if deployment != "" {
		pattern = deployment
	}
	matches, err := filepath.Glob(filepath.Join(home, "agents", pattern, "*", profile+".json"))
	if err != nil {
		return nil
	}
	sort.Strings(matches)
	return matches
}

// loadedEnrollment is a stored enrollment that passed every check.
type loadedEnrollment struct {
	stored   storedEnrollment
	signer   *ClientAssertionSigner
	jsonPath string
}

// loadStoredEnrollment reads and checks the enrollment at a JSON path. Every
// failure is a *ConfigError that names the file. The key never appears in
// an error.
func loadStoredEnrollment(jsonPath string) (*loadedEnrollment, error) {
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil, configErrorf("the stored enrollment %s cannot be read: %s", jsonPath, pathErrorText(err))
	}
	var stored storedEnrollment
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, configErrorf("the stored enrollment %s is not valid JSON. Delete it and its key file, then enroll the agent again", jsonPath)
	}
	if stored.Version != storedEnrollmentVersion {
		return nil, configErrorf("the stored enrollment %s has version %d, and this SDK reads version %d. "+
			"Update the SDK, or enroll the agent again", jsonPath, stored.Version, storedEnrollmentVersion)
	}
	if stored.AgentID == "" || stored.Issuer == "" || stored.KeyID == "" {
		return nil, configErrorf("the stored enrollment %s lacks agent_id, issuer or key_id. Enroll the agent again", jsonPath)
	}
	if stored.KeyFile == "" || strings.ContainsAny(stored.KeyFile, `/\`) || stored.KeyFile == "." || stored.KeyFile == ".." {
		return nil, configErrorf("the stored enrollment %s names a key_file that is not a file name in the same directory", jsonPath)
	}
	if stored.KeyAlg != "" && stored.KeyAlg != "ES256" {
		return nil, configErrorf("the stored enrollment %s names the key algorithm %q, and this SDK reads ES256", jsonPath, stored.KeyAlg)
	}

	keyPath := filepath.Join(filepath.Dir(jsonPath), stored.KeyFile)
	pemData, err := readPrivateKeyFile(keyPath)
	if err != nil {
		return nil, err
	}
	signer, err := LoadClientAssertionSigner(string(pemData), ClientAssertionOptions{KeyID: stored.KeyID})
	if err != nil {
		// The cause could quote parts of the file: name the path only.
		return nil, configErrorf("the key file %s does not hold a private key that this SDK can read. Enroll the agent again", keyPath)
	}
	jwk, err := signer.PublicJWK()
	if err != nil {
		return nil, configErrorf("the key file %s does not hold a usable key. Enroll the agent again", keyPath)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil || signer.Algorithm() != "ES256" || thumbprint != stored.KeyID {
		return nil, configErrorf("the key file %s does not hold the key that %s names (key_id). "+
			"The two files do not belong together: enroll the agent again", keyPath, jsonPath)
	}
	return &loadedEnrollment{stored: stored, signer: signer, jsonPath: jsonPath}, nil
}

// readPrivateKeyFile reads a key file after the checks on its access rules.
// The checks run on the open file, so the file that is read is the file
// that was checked.
func readPrivateKeyFile(keyPath string) ([]byte, error) {
	file, err := os.Open(keyPath)
	if err != nil {
		return nil, configErrorf("the key file %s cannot be read: %s", keyPath, pathErrorText(err))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, configErrorf("the key file %s is not a regular file", keyPath)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, configErrorf("the key file %s can be read or written by other users (mode %04o). "+
				"Run: chmod 600 %s", keyPath, info.Mode().Perm(), keyPath)
		}
		if !ownedByCurrentUser(info) {
			return nil, configErrorf("the key file %s belongs to another user. The agent's key must belong to the user "+
				"that runs the agent, with chmod 600", keyPath)
		}
	}
	// A private key is small: refuse to read something else in its place.
	data, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return nil, configErrorf("the key file %s cannot be read: %s", keyPath, pathErrorText(err))
	}
	return data, nil
}

// pathErrorText is the cause of a file error without its path, which the
// message already names.
func pathErrorText(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// writeStoredEnrollment writes the key file and then the JSON file. Each
// file is created with its final mode under a temporary name in the same
// directory and then moved into place. Without replace, a file that exists
// is never overwritten.
func writeStoredEnrollment(location enrollmentLocation, privateKeyPEM string, stored storedEnrollment, replace bool) error {
	if err := os.MkdirAll(location.dir, enrollmentDirMode); err != nil {
		return configErrorf("the store directory %s cannot be created: %s", location.dir, pathErrorText(err))
	}
	// MkdirAll applies the process's umask, and it leaves a directory that
	// existed as it was. The directory of this enrollment is made private.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(location.dir, enrollmentDirMode); err != nil {
			return configErrorf("the store directory %s cannot be restricted to its owner: %s", location.dir, pathErrorText(err))
		}
	}
	document, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return newError(ErrLumoAuth, CodeError, "could not encode the enrollment")
	}
	// The key first: a stored enrollment is complete when both files exist.
	if err := writeFileAtomically(location.keyPath, []byte(privateKeyPEM), replace); err != nil {
		return err
	}
	if err := writeFileAtomically(location.jsonPath, append(document, '\n'), replace); err != nil {
		if !replace {
			// Without its JSON file the key is of no use to anyone.
			_ = os.Remove(location.keyPath)
		}
		return err
	}
	return nil
}

// writeFileAtomically creates path with mode 0600 and the given content. The
// content goes to a new temporary file in the same directory (exclusive
// create, final mode from the start), which is then moved into place. With
// replace false the move fails when path exists.
func writeFileAtomically(path string, content []byte, replace bool) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return newError(ErrLumoAuth, CodeError, "could not create a temporary file name")
	}
	temporary := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+"."+hex.EncodeToString(suffix)+".tmp")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, enrollmentFileMode)
	if err != nil {
		return configErrorf("the file %s cannot be created: %s", path, pathErrorText(err))
	}
	cleanup := func() { _ = os.Remove(temporary) }
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		cleanup()
		return configErrorf("the file %s cannot be written: %s", path, pathErrorText(err))
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return configErrorf("the file %s cannot be written: %s", path, pathErrorText(err))
	}
	if err := file.Close(); err != nil {
		cleanup()
		return configErrorf("the file %s cannot be written: %s", path, pathErrorText(err))
	}

	if replace {
		if err := os.Rename(temporary, path); err != nil {
			cleanup()
			return configErrorf("the file %s cannot be put in place: %s", path, linkErrorText(err))
		}
		return nil
	}
	// A hard link fails when the name exists, so two processes cannot both
	// store an enrollment under one name.
	if err := os.Link(temporary, path); err != nil {
		if errors.Is(err, fs.ErrExist) || fileExists(path) {
			cleanup()
			return configErrorf("the file %s exists already. An enrollment is never overwritten: "+
				"pass EnrollOptions.Replace, or delete the two files of the profile", path)
		}
		// A file system without hard links: move the file. The check above
		// saw no file under this name.
		if err := os.Rename(temporary, path); err != nil {
			cleanup()
			return configErrorf("the file %s cannot be put in place: %s", path, linkErrorText(err))
		}
		return nil
	}
	cleanup()
	return nil
}

// linkErrorText is the cause of a rename or link error without its paths.
func linkErrorText(err error) string {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return linkErr.Err.Error()
	}
	return pathErrorText(err)
}
