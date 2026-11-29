package core

import (
	"context"

	"github.com/stephnangue/warden/framework"
	"github.com/stephnangue/warden/logical"
)

// bootstrapPending is a declared object no run has reached yet.
const bootstrapPending = "pending"

// pathBootstrap returns sys/bootstrap, the outcome of the last bootstrap run,
// and sys/bootstrap/apply, which starts a run now. Root namespace only
// (restrictedSysAPIs); normal paths under policy, which warden-viewer and
// warden-security-admin read and only warden-admin and warden-root call apply
// on.
func (b *SystemBackend) pathBootstrap() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "bootstrap$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation: &framework.PathOperation{Callback: b.handleBootstrapRead, Summary: "Read the outcome of the last bootstrap run"},
			},
			HelpSynopsis: "Read the outcome of the last bootstrap run",
			HelpDescription: "Each object the server config's bootstrap block declares, with its status (pending, applied, " +
				"failed, blocked, conflict, or removed for an owned object the block dropped), when it entered it, and " +
				"the error, what it waits on, a note and the warnings of its last write. No config value appears.",
		},
		{
			Pattern: "bootstrap/apply$",
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.UpdateOperation: &framework.PathOperation{Callback: b.handleBootstrapApply, Summary: "Run the bootstrap now"},
			},
			HelpSynopsis: "Run the bootstrap now",
			HelpDescription: "Starts a run on the active node with the bootstrap block its config holds, every object tried " +
				"again, failures included, without waiting for the retry timer. It takes no body, so it can't change what " +
				"is declared. A run already going is left alone.",
		},
	}
}

// handleBootstrapRead handles GET sys/bootstrap: the last run's outcome, from
// the active node's memory; until this node's first run ends, the last run of
// any node, from the status cache; before any run, the declared objects,
// pending. configured says whether this node's config holds a bootstrap
// block. A group's note also says which native identities it grants nothing
// to, because an entity claims them, as of the read. Names, types, statuses
// and the handlers' messages only: never a config value.
func (b *SystemBackend) handleBootstrapRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	bs := b.core.bootstrap
	configured := bs != nil && bs.block != nil
	var report *bootstrapReport
	if bs != nil {
		report = bs.last.Load()
	}
	if report == nil {
		report = b.core.readBootstrapStatus(ctx)
	}
	if report == nil && configured {
		report = bs.pending()
	}
	data := map[string]any{"configured": configured, "objects": []*bootstrapObject{}}
	if report == nil {
		return b.respondSuccess(data), nil
	}
	// What a group grants nothing to is read now, from the entity index: a
	// claim made since the run, or before the group existed, shows at once.
	notes := b.core.bootstrapClaimNotes(ctx)
	objects := make([]*bootstrapObject, len(report.Objects))
	for i, o := range report.Objects {
		objects[i] = o
		if note := notes[o.Name]; note != "" && o.Kind == bootstrapKindGroup && o.Status != bootstrapRemoved {
			withNote := *o
			if withNote.Note != "" {
				withNote.Note += "; "
			}
			withNote.Note += note
			objects[i] = &withNote
		}
	}
	data["objects"] = objects
	if report.Hash != "" {
		data["applied_hash"] = shortHash(report.Hash)
		data["applied_at"] = report.At
		data["applied_by"] = report.By
	}
	return b.respondSuccess(data), nil
}

// handleBootstrapApply handles PUT sys/bootstrap/apply. It only starts the
// run and answers: the run lives on the node's active context, not the
// request's.
func (b *SystemBackend) handleBootstrapApply(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	started, err := b.core.applyBootstrap()
	if err != nil {
		return logical.ErrorResponse(err), nil
	}
	data := map[string]any{"started": started}
	if !started {
		appendWarnings(data, "a run is going on; none was started: read sys/bootstrap once it ends")
	}
	return b.respondSuccess(data), nil
}

// pending is the report before any run: every object the bootstrap block
// declares, pending, in the order a run reaches them.
func (b *bootstrapper) pending() *bootstrapReport {
	report := &bootstrapReport{}
	for _, a := range b.block.Auths {
		report.Objects = append(report.Objects, &bootstrapObject{Kind: bootstrapKindAuth, Name: a.Path, Type: a.Type, Status: bootstrapPending})
	}
	if b.block.AutoAuthPath != "" {
		report.Objects = append(report.Objects, &bootstrapObject{Kind: bootstrapKindSetting, Name: "auto_auth_path", Status: bootstrapPending})
	}
	for _, g := range b.block.Groups {
		report.Objects = append(report.Objects, &bootstrapObject{Kind: bootstrapKindGroup, Name: g.Name, Status: bootstrapPending})
	}
	return report
}
