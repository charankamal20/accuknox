clean:
	@rm xdp-drop.o
	@rm main

buildc: clean
	@clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -c ../c_files/xdp_drop.c -o xdp-drop.o

buildgo:
	@go build .

build: clean buildc buildgo
