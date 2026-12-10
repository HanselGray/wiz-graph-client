// SPDX-License-Identifier: Apache-2.0

package config

import (
	"regexp"

	wizerr "github.com/HanselGray/wiz-graph-ql-client/internal/errors"
)

// Token character sets.  A token that carries whitespace, CR/LF or any other character outside
// these sets is refused BEFORE it can reach a header or an error message.
//
// Access token: a JWT, three base64url segments joined by dots.  Refresh token and client id: opaque;
// the live Wiz refresh value is standard base64, so '+', '/' and '=' are allowed.  Neither set contains whitespace,
// control characters or quotes.
const maxTokenLen = 8192

var (
	accessTokenRE  = regexp.MustCompile(`\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\z`)
	refreshTokenRE = regexp.MustCompile(`\A[A-Za-z0-9._~+/=-]+\z`)
)

// TokenKind selects the character set.
type TokenKind int

const (
	// AccessToken is a JWT.
	AccessToken TokenKind = iota
	// RefreshToken is the refresh token or the client id.
	RefreshToken
)

// CheckToken returns nil if value is a plain ASCII token of the right character set.  The error text is fixed: it
// never contains the value or any part of it.
func CheckToken(value string, kind TokenKind) error {
	re, name := accessTokenRE, "access"
	if kind == RefreshToken {
		re, name = refreshTokenRE, "refresh"
	}
	if len(value) == 0 || len(value) > maxTokenLen || !re.MatchString(value) {
		return wizerr.New(wizerr.AuthRequired, "The "+name+" token has characters that are not allowed in a token "+
			"(or is empty or too long); log in again").WithDetail("kind", "bad_token")
	}
	return nil
}
