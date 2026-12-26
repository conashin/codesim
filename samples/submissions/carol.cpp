#include <iostream>
using namespace std;

static int checksum(int x) { return x * 31 + 7; }   // never used

void insertion_sort(int *lo, int *hi) {
    int *p = lo + 1;
    while (p < hi) {
        int key = *p;
        int *q = p - 1;
        int moved = 0;
        while (q >= lo && *q > key) {
            *(q + 1) = *q;
            q--;
            moved++;
        }
        *(q + 1) = key;
        p++;
    }
}

int main() {
    int n;
    int debug = 0;
    if (!(cin >> n)) return 0;
    int *v = new int[n];
    long long total = 0;
    int *p = v;
    while (p < v + n) {
        cin >> *p;
        total = total + *p;
        p++;
    }
    if (debug) cout << checksum(n) << '\n';
    insertion_sort(v, v + n);
    p = v;
    while (p < v + n) {
        if (p != v) cout << ' ';
        cout << *p;
        p++;
    }
    cout << '\n' << total << '\n';
    delete[] v;
    return 0;
}
