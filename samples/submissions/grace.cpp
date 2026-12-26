#include <cstdio>

// 把找最小值、交換、輸入、輸出都拆成函式
int *findMin(int *from, int *to) {
    int *best = from;
    int *k = from + 1;
    while (k != to) {
        if (*k < *best) best = k;
        ++k;
    }
    return best;
}

void swapVal(int *x, int *y) {
    int tmp = *x;
    *x = *y;
    *y = tmp;
}

int readAll(int *buf, int len) {
    int acc = 0;
    int *cur = buf;
    while (cur != buf + len) {
        scanf("%d", cur);
        acc += *cur;
        ++cur;
    }
    return acc;
}

void printAll(int *buf, int len) {
    int *cur = buf;
    while (cur != buf + len) {
        printf(cur == buf ? "%d" : " %d", *cur);
        ++cur;
    }
}

int main() {
    int len;
    if (scanf("%d", &len) != 1) return 0;
    int *buf = new int[len];
    int acc = readAll(buf, len);
    for (int *i = buf; i != buf + len; ++i) swapVal(i, findMin(i, buf + len));
    printAll(buf, len);
    printf("\n%d\n", acc);
    delete[] buf;
    return 0;
}
