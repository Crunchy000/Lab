package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	fmt.Println("hello from go", os.Args)
	os.WriteFile("g.txt", []byte("x"), 0644)
	b, err := os.ReadFile("g.txt")
	fmt.Println(string(b), err)
	done := make(chan int)
	go func() { time.Sleep(10 * time.Millisecond); done <- 1 }()
	<-done
	fmt.Println("goroutine ok")
}
