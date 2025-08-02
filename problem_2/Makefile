clean:
	@rm bin/cgroup_filter.o
	@rm loader

buildc:
	@clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -c ../c_files/cgroup_filter.c -o ../bin/cgroup_filter.o

buildgo:
	@go build -o loader .

build: clean buildc buildgo
