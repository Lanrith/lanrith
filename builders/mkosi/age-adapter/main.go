// Command lanrith-age streams files using a passphrase supplied on a private pipe.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
)

const maxPassword = 1024

func password() (string, error) {
	data, err := io.ReadAll(io.LimitReader(os.Stdin, maxPassword+1))
	if err != nil || len(data) == 0 || len(data) > maxPassword {
		return "", errors.New("invalid passphrase input")
	}
	return string(data), nil
}

func decrypt(src io.Reader, pass string) (io.Reader, error) {
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(18)
	return age.Decrypt(src, id)
}

// transform streams between files or from a file to stdout. Standard input
// carries only the passphrase, so it never appears in the process list.
func transform(mode string, args []string) (err error) {
	if len(args) != 2 {
		return errors.New("expected input and output paths")
	}
	src, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer src.Close()
	pass, err := password()
	if err != nil {
		return err
	}

	dst := os.Stdout
	if args[1] != "-" {
		dst, err = os.OpenFile(args[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := dst.Close(); err == nil {
				err = closeErr
			}
			if err != nil {
				os.Remove(args[1])
			}
		}()
	}
	if mode == "seal" {
		recipient, err := age.NewScryptRecipient(pass)
		if err != nil {
			return err
		}
		writer, err := age.Encrypt(dst, recipient)
		if err != nil {
			return err
		}
		if _, err = io.Copy(writer, src); err != nil {
			return err
		}
		return writer.Close()
	}

	reader, err := decrypt(src, pass)
	if err != nil {
		return errors.New("could not unlock release")
	}
	_, err = io.Copy(dst, reader)
	return err
}

func main() {
	if len(os.Args) != 4 || (os.Args[1] != "open" && os.Args[1] != "seal") {
		fmt.Fprintln(os.Stderr, "expected open or seal, input path and output path")
		os.Exit(2)
	}
	if err := transform(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
