package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"

	"github.com/eli32-vlc/msnpd/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "msnpd:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		configPath := fs.String("config", "config.yaml", "config path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if _, err := os.Stat(*configPath); err == nil {
			return fmt.Errorf("%s already exists", *configPath)
		}
		return server.WriteDefaultConfig(*configPath)

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		configPath := fs.String("config", "config.yaml", "config path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		cfg, err := server.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		store, err := server.OpenStore(cfg.DatabasePath)
		if err != nil {
			return err
		}
		defer store.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Printf("msnpd listening: dispatch=%s notification=%s switchboard=%s public-host=%s\n", cfg.DispatchAddr, cfg.NotificationAddr, cfg.SwitchboardAddr, cfg.PublicHost)
		return server.New(cfg, store).Run(ctx)

	case "user":
		return runUser(args[1:])

	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runUser(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("user subcommand required: add or list")
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("user add", flag.ContinueOnError)
		configPath := fs.String("config", "config.yaml", "config path")
		email := fs.String("email", "", "email handle")
		name := fs.String("name", "", "display name")
		password := fs.String("password", "", "password")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *email == "" || *password == "" {
			return fmt.Errorf("-email and -password are required")
		}
		cfg, err := server.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		store, err := server.OpenStore(cfg.DatabasePath)
		if err != nil {
			return err
		}
		defer store.Close()
		user, err := store.CreateUser(*email, *name, *password)
		if err != nil {
			return err
		}
		fmt.Printf("created %s (%s)\n", user.Email, user.DisplayName)
		return nil

	case "list":
		fs := flag.NewFlagSet("user list", flag.ContinueOnError)
		configPath := fs.String("config", "config.yaml", "config path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		cfg, err := server.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		store, err := server.OpenStore(cfg.DatabasePath)
		if err != nil {
			return err
		}
		defer store.Close()
		users, err := store.ListUsers()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "EMAIL\tDISPLAY NAME\tREVISION")
		for _, user := range users {
			fmt.Fprintf(tw, "%s\t%s\t%d\n", user.Email, user.DisplayName, user.Revision)
		}
		return tw.Flush()
	}
	return fmt.Errorf("unknown user subcommand %q", args[0])
}

func usage() {
	fmt.Println(`Usage:
  msnpd init   [-config config.yaml]
  msnpd serve  [-config config.yaml]
  msnpd user add  -email user@example.com -password password [-name display-name] [-config config.yaml]
  msnpd user list [-config config.yaml]`)
}
