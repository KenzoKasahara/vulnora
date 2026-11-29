package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/term"
)

// maxTokenLine は、set-token が読む1行の上限（バイト）。トークンは 100 バイトに満たない。
const maxTokenLine = 1024

// readTokenLine は、API トークンを1行読む。
// 端末から入力するときは、貼り付けた文字を画面とスクロールバックに残さないよう、表示を止めて読む（Issue #215）。
// パイプやファイルから渡したときは、今までどおり1行読む。
func readTokenLine(r io.Reader) (string, error) {
	if f, ok := r.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		return readHiddenLine(int(f.Fd()))
	}
	line, err := bufio.NewReader(io.LimitReader(r, maxTokenLine)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// readHiddenLine は、端末の表示を止めて1行読む。
// 入力するのは CLI を動かしている本人の端末だけなので、長さの上限は読み終えてから確かめる。
func readHiddenLine(fd int) (string, error) {
	fmt.Fprintln(os.Stderr, "（貼り付けた文字は表示されません）")

	// 入力中に Ctrl-C で止めたときも、端末の表示を元に戻してから終える。戻さないと、シェルに戻っても打った文字が見えない。
	if state, err := term.GetState(fd); err == nil {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		done := make(chan struct{})
		defer func() {
			signal.Stop(sig)
			close(done)
		}()
		go func() {
			select {
			case <-sig:
				_ = term.Restore(fd, state)
				fmt.Fprintln(os.Stderr)
				os.Exit(130)
			case <-done:
			}
		}()
	}

	b, err := term.ReadPassword(fd)
	// 表示を止めている間は Enter の改行も出ないため、次の表示が同じ行に続かないよう改行する。
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len(b) > maxTokenLine {
		return "", errors.New("入力が長すぎます")
	}
	return strings.TrimSpace(string(b)), nil
}
