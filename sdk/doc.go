// Package coffer is the Go client of Coffer, the credential service for
// Ward. Each call takes the caller's current Ward access token, so that
// clients refresh sessions without building a new Client: New names
// Coffer's base URL, after which credential administrators Register,
// Rotate, Activate, Disable and Audit credentials, and agents Invoke a
// granted operation and check its Operation.
//
// The package is named coffer and its path ends in sdk, so import it by
// name:
//
//	import coffer "github.com/luminyra/coffer/sdk"
package coffer
