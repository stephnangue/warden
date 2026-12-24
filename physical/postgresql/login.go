package postgresql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/stephnangue/warden/physical"
)

// openDB opens the database connURL names. With a login, each new connection
// signs in with what it returns then, and with nothing connURL, a variable or
// a file holds.
func openDB(connURL string, login loginFunc) (*sql.DB, error) {
	if login == nil {
		return sql.Open("pgx", connURL)
	}
	user, err := urlUser(connURL)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(&loginConnector{connURL: connURL, urlUser: user, login: login}), nil
}

type loginFunc = func(ctx context.Context, refused *physical.Login) (physical.Login, error)

// loginConnector opens connections that each sign in with the login of that
// moment. A connection already open is not concerned by a later one: the
// database checks a password once.
type loginConnector struct {
	connURL string
	urlUser string // "" when connURL names none
	login   loginFunc
}

// Connect implements driver.Connector. When the database refuses the login, it
// tries once more if there is another by now.
func (c *loginConnector) Connect(ctx context.Context) (driver.Conn, error) {
	login, err := c.login(ctx, nil)
	if err != nil {
		return nil, err
	}
	conn, err := c.connect(ctx, login)
	if !loginRefused(err) {
		return conn, err
	}
	next, nextErr := c.login(ctx, &login)
	switch {
	case nextErr != nil:
		return nil, fmt.Errorf("%w; %w", err, nextErr)
	case next == login:
		return nil, err
	}
	return c.connect(ctx, next)
}

// Driver implements driver.Connector.
func (c *loginConnector) Driver() driver.Driver { return stdlib.GetDefaultDriver() }

func (c *loginConnector) connect(ctx context.Context, login physical.Login) (driver.Conn, error) {
	if c.urlUser != "" && c.urlUser != login.User {
		return nil, fmt.Errorf("connection_url names the user %q, and the storage's badge signs in as %q; leave the user out of the URL",
			c.urlUser, login.User)
	}
	// Parsed for each connection, as the driver does: the URL may name a CA
	// bundle, which is replaced under a running server.
	config, err := pgx.ParseConfig(c.connURL)
	if err != nil {
		return nil, err
	}
	config.User, config.Password = login.User, login.Password
	return stdlib.GetConnector(*config).Connect(ctx)
}

// loginRefused reports whether err is the database refusing a user or its
// password.
func loginRefused(err error) bool {
	var refused *pgconn.PgError
	// invalid_password, invalid_authorization_specification
	return errors.As(err, &refused) && (refused.Code == "28P01" || refused.Code == "28000")
}

// CheckLoginURL refuses a connection URL that holds a password, for a storage
// that signs in with a badge. conf is the storage's config, its connection_url
// resolved. It connects to nothing.
func CheckLoginURL(conf map[string]string) error {
	_, err := urlUser(connectionURL(conf))
	return err
}

// PasswordIn says where the password is that a storage with no badge signs in
// with: "connection_url" or the name of a variable, "" when it finds none. conf
// is the storage's config, its connection_url resolved. It reads no password
// file, and leaves what is wrong with the URL to the driver.
func PasswordIn(conf map[string]string) string {
	_, password, err := urlLogin(connectionURL(conf))
	switch {
	case err != nil:
		return ""
	case password:
		return connectionURLIn()
	case os.Getenv("PGPASSWORD") != "":
		return "PGPASSWORD"
	default:
		return ""
	}
}

// connectionURLIn is where connectionURL takes the URL from.
func connectionURLIn() string {
	if os.Getenv(connectionURLEnv) != "" {
		return connectionURLEnv
	}
	return "connection_url"
}

// urlUser returns the user connURL names, "" for none, and refuses a password
// in it. The driver can't tell: it fills in what the URL leaves out from
// PGUSER, PGPASSWORD and files.
func urlUser(connURL string) (string, error) {
	user, password, err := urlLogin(connURL)
	if err != nil {
		return "", err
	}
	if password {
		return "", fmt.Errorf("%s holds a password, and the storage's badge gives it one; take it out of the URL", connectionURLIn())
	}
	return user, nil
}

// urlLogin returns the user connURL names, "" for none, and whether it holds a
// password. It follows the driver's rules, but reads the text alone and none of
// the files it names, which are on the server when a config is checked in CI.
// What else is wrong with it is the driver's to say. No error quotes it, since
// it may hold a password.
func urlLogin(connURL string) (user string, password bool, err error) {
	see := func(key, value string) {
		switch key {
		case "user":
			user = value
		case "password":
			password = password || value != ""
		}
	}
	rest, isURL := strings.CutPrefix(connURL, "postgres://")
	if !isURL {
		rest, isURL = strings.CutPrefix(connURL, "postgresql://")
	}
	if !isURL {
		err := eachKeyValue(connURL, see)
		return user, password, err
	}

	// seeEscaped is see for a key and a value as a URL has them.
	seeEscaped := func(key, value string) error {
		key, keyErr := url.PathUnescape(strings.Trim(key, " "))
		value, valueErr := url.PathUnescape(strings.Trim(value, " "))
		if keyErr != nil || valueErr != nil {
			return errors.New("connection_url: a % is not followed by two hexadecimal digits")
		}
		see(key, value)
		return nil
	}
	if i := strings.IndexAny(rest, "@/"); i >= 0 && rest[i] == '@' {
		name, secret, _ := strings.Cut(rest[:i], ":")
		if err := errors.Join(seeEscaped("user", name), seeEscaped("password", secret)); err != nil {
			return "", false, err
		}
		rest = rest[i+1:]
	}
	_, query, _ := strings.Cut(rest, "?")
	for pair := range strings.SplitSeq(query, "&") {
		key, value, _ := strings.Cut(pair, "=")
		if err := seeEscaped(key, value); err != nil {
			return "", false, err
		}
	}
	return user, password, nil
}

// eachKeyValue calls see with each pair of s, a list such as
// "host=db password='p w'". A backslash escapes the character after it.
func eachKeyValue(s string, see func(key, value string)) error {
	const spaces = " \t\n\r\v\f"
	for s = strings.TrimLeft(s, spaces); s != ""; s = strings.TrimLeft(s, spaces) {
		key, rest, ok := strings.Cut(s, "=")
		if !ok {
			return errors.New("connection_url: want a postgres:// URL, or a list of key=value pairs")
		}
		rest = strings.TrimLeft(rest, spaces)
		end := spaces
		if strings.HasPrefix(rest, "'") {
			rest, end = rest[1:], "'"
		}
		var value strings.Builder
		i := 0
		for ; i < len(rest) && !strings.ContainsRune(end, rune(rest[i])); i++ {
			if rest[i] == '\\' {
				if i++; i == len(rest) {
					break
				}
			}
			value.WriteByte(rest[i])
		}
		if end == "'" {
			if i >= len(rest) {
				return errors.New("connection_url: a quoted value has no closing quote")
			}
			i++
		}
		s = rest[i:]
		see(strings.Trim(key, spaces), value.String())
	}
	return nil
}
