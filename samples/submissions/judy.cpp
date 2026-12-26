#include <iostream>
using namespace std;

// 想鑽規則漏洞：用巨集和 i[arr] 偷偷做下標
#define GET(a, i) a[i]

int main() {
    int n;
    if (!(cin >> n)) return 0;
    int *a = new int[n];
    long long sum = 0;
    for (int i = 0; i < n; i++) {
        cin >> *(a + i);          // 合法：指標存取
        sum += GET(a, i);         // 違規：巨集包裝的 a[i]
    }
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (j[a] < i[a]) {    // 違規：反寫的下標
                int t = i[a]; i[a] = j[a]; j[a] = t;
            }
    for (int i = 0; i < n; i++) cout << (i ? " " : "") << *(a + i);
    cout << "\n" << sum << "\n";
    delete[] a;
    return 0;
}
