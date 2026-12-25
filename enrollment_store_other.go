//go:build !unix

package lumoauth

import "io/fs"

// ownedByCurrentUser is true on a system without POSIX owners. On Windows
// the store is in the user's profile directory, whose access rules limit it
// to that user.
func ownedByCurrentUser(fs.FileInfo) bool { return true }
