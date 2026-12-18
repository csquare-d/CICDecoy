package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/cicdecoy/cli/pkg/k8s"
	"github.com/spf13/cobra"
)

// ── Honeytoken ───────────────────────────────────────

func newHoneytokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "honeytoken",
		Short: "Manage honeytokens",
	}

	cmd.AddCommand(
		newHoneytokenListCmd(),
		newHoneytokenGetCmd(),
		newHoneytokenTriggersCmd(),
		newHoneytokenDeleteCmd(),
	)

	return cmd
}

func newHoneytokenListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List honeytoken CRDs from the cluster",
		RunE: func(cmd *cobra.Command, args []string) error {
			kc, err := getKubeClient()
			if err != nil {
				return err
			}
			tokens, err := kc.ListHoneytokenCRDs()
			if err != nil {
				return err
			}
			if jsonOutput {
				return printer.JSON(tokens)
			}
			printer.Ln()
			printer.Table(
				[]string{"NAME", "TYPE", "DECOY", "PATH", "ALERT", "STATUS"},
				honeytokenCRDRows(tokens),
			)
			return nil
		},
	}
}

func newHoneytokenGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <name>",
		Short: "Get details of a specific honeytoken",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			kc, err := getKubeClient()
			if err != nil {
				return err
			}
			detail, err := kc.GetHoneytoken(args[0])
			if err != nil {
				return err
			}
			if jsonOutput {
				return printer.JSON(detail)
			}

			// Format as key-value detail view
			raw, err := json.MarshalIndent(detail, "", "  ")
			if err != nil {
				return err
			}

			printer.Ln()
			printer.Header("Honeytoken: %s", args[0])
			printer.Ln()
			fmt.Println(string(raw))
			return nil
		},
	}
}

func newHoneytokenTriggersCmd() *cobra.Command {
	var (
		triggered bool
		since     string
	)

	cmd := &cobra.Command{
		Use:   "triggers",
		Short: "List recent honeytoken trigger events from the database",
		RunE: func(cmd *cobra.Command, args []string) error {
			dbc, err := getDBClient()
			if err != nil {
				return err
			}

			tokens, err := dbc.ListHoneytokens(context.Background(), triggered, since)
			if err != nil {
				return err
			}

			if jsonOutput {
				return printer.JSON(tokens)
			}

			printer.Ln()
			printer.Table(
				[]string{"TOKEN", "TYPE", "DECOY", "TRIGGERED", "LAST TRIGGER", "SOURCE IP"},
				honeytokenRows(tokens),
			)

			return nil
		},
	}

	cmd.Flags().BoolVar(&triggered, "triggered", false, "show only triggered tokens")
	cmd.Flags().StringVar(&since, "since", "30d", "time filter")

	return cmd
}

func newHoneytokenDeleteCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a honeytoken CRD",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]

			if !force {
				fmt.Printf("Delete honeytoken %q? [y/N] ", name)
				reader := bufio.NewReader(os.Stdin)
				answer, _ := reader.ReadString('\n')
				answer = strings.TrimSpace(strings.ToLower(answer))
				if answer != "y" && answer != "yes" {
					printer.Info("Aborted")
					return nil
				}
			}

			kc, err := getKubeClient()
			if err != nil {
				return err
			}
			if err := kc.DeleteHoneytoken(name); err != nil {
				return err
			}
			printer.Success("Deleted honeytoken %s", name)
			return nil
		},
	}

	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation prompt")

	return cmd
}

// ── Row Helpers ──────────────────────────────────────

func honeytokenCRDRows(tokens []k8s.HoneytokenCRDRow) [][]string {
	var rows [][]string
	for _, t := range tokens {
		rows = append(rows, []string{
			t.Name, t.Type, t.Decoy, t.Path, t.Alert, t.Status,
		})
	}
	return rows
}
