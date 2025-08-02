package main

import (
	"fmt"
	"sync"
)

func main() {
	wg := sync.WaitGroup{}
	cnp := make(chan func(), 10)

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			for f := range cnp {
				f()
			}
            wg.Done()
		}()
	}

	cnp <- func() {
		fmt.Println("HERE1")
	}

	fmt.Println("Hello")
    close(cnp)
	wg.Wait()
}
