// Package redu is a Go client for the redu.cloud API. Version 0.1 covers sandboxes: isolated machines started
// from a template, for running commands.
//
//	client, err := redu.NewClient(redu.WithAPIKey(os.Getenv("REDU_API_KEY")))
//	if err != nil {
//		return err
//	}
//	sb, err := client.Sandboxes.Create(ctx, redu.CreateSandboxInput{Template: "ubuntu-node"}, nil)
//	if err != nil {
//		return err
//	}
//	defer client.Sandboxes.Delete(context.Background(), sb.ID, nil)
//	out, err := client.Sandboxes.Exec(ctx, sb.ID, redu.ExecInput{Command: "node -v"}, nil)
//
// Every call takes a context.Context. Every refusal or failure is an *Error carrying redu's stable Code, its
// Message and Hint; use AsError or IsCode to read it. The client uses only the standard library.
//
// Where sandboxes are not available for an account, every sandbox route answers it 403 sandboxes_not_available.
// Sandboxes are documented at https://docs.redu.cloud/Services/sandboxes.
package redu
