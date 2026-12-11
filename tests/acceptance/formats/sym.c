static volatile int fixture_value = 41;
__attribute__((noinline)) static int fixture_symbol(int n) { return n + 1; }
int main(void) { return fixture_symbol(fixture_value) == 42 ? 0 : 1; }
