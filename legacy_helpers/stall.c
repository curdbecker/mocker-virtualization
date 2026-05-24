// Simple helper that can be used as a dummy drop-in replacement for 
// com.docker.virtualization to keep com.docker.backend happy while
// doing debugging or manual tests with com.docker.virtualization
//
// cc -o com.docker.virtualization stall.c

#include <unistd.h>

int main(int argc, char *argv[]) {
    while (1) {
      sleep(60);
    }
    return 0;
}
