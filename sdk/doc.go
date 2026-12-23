// Package coffer is the Go client of Coffer, which performs actions at
// services such as GitHub with credentials that its callers never see.
//
// Each call takes the caller's current Ward access token, so that clients
// refresh sessions without building a new Client. An agent asks for Actions
// and calls Invoke; its own identity is a Ward machine, whose tokens ward's
// SDK gets. A manager calls Register, Grant, Approvals, Approve and the
// rest.
//
// The package is named coffer and its path ends in sdk, so import it by
// name:
//
//	import coffer "github.com/luminyra/coffer/sdk"
package coffer
