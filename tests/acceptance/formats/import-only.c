#include <sys/socket.h>
/* Reference the address; the fixture never invokes socket(). */
int main(void) {
    int (*volatile fn)(int,int,int) = socket;
    return fn == 0;
}
