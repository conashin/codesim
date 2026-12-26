#include <iostream>
using namespace std;

// 插入排序：全程使用指標存取
void insertionSort(int *begin, int *end) {
    for (int *p = begin + 1; p < end; ++p) {
        int key = *p;
        int *q = p - 1;
        while (q >= begin && *q > key) {
            *(q + 1) = *q;
            --q;
        }
        *(q + 1) = key;
    }
}

int main() {
    int n;
    if (!(cin >> n)) return 0;
    int *data = new int[n];
    long long total = 0;
    for (int *p = data; p < data + n; ++p) {
        cin >> *p;
        total += *p;
    }
    insertionSort(data, data + n);
    for (int *p = data; p < data + n; ++p) {
        if (p != data) cout << ' ';
        cout << *p;
    }
    cout << '\n' << total << '\n';
    delete[] data;
    return 0;
}
