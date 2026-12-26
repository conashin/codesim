#include <cstdio>

int main() {
    int n;
    if (scanf("%d", &n) != 1) return 0;
    int *a = new int[n];
    int sum = 0;
    for (int *p = a; p != a + n; p++) {
        scanf("%d", p);
        sum += *p;
    }
    // selection sort
    for (int *i = a; i != a + n; i++) {
        int *m = i;
        for (int *j = i + 1; j != a + n; j++)
            if (*j < *m) m = j;
        int t = *i; *i = *m; *m = t;
    }
    for (int *p = a; p != a + n; p++) printf(p == a ? "%d" : " %d", *p);
    printf("\n%d\n", sum);
    delete[] a;
    return 0;
}
