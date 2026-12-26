#include <bits/stdc++.h>
using namespace std;

int main() {
    ios::sync_with_stdio(false);
    int n;
    if (!(cin >> n)) return 0;
    vector<long long> v(n);
    for (auto &x : v) cin >> x;
    sort(v.begin(), v.end());
    long long total = accumulate(v.begin(), v.end(), 0LL);
    bool first = true;
    for (auto x : v) {
        if (!first) cout << " ";
        cout << x;
        first = false;
    }
    cout << endl << total << endl;
    return 0;
}
