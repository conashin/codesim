#include <iostream>
using namespace std;

/* sort the numbers in place */
void sortNums(int *first, int *last)
{
    for (int *it = first + 1; it < last; ++it)
    {
        int cur = *it;
        int *prev = it - 1;
        while (prev >= first && *prev > cur)
        {
            *(prev + 1) = *prev;
            --prev;
        }
        *(prev + 1) = cur;
    }
}

int main()
{
    int cnt;
    if (!(cin >> cnt)) return 0;
    long long sum = 0;
    int *nums = new int[cnt];
    for (int *it = nums; it < nums + cnt; ++it)
    {
        cin >> *it;
        sum += *it;
    }
    sortNums(nums, nums + cnt);
    for (int *it = nums; it < nums + cnt; ++it)
    {
        if (it != nums) cout << ' ';
        cout << *it;
    }
    cout << '\n' << sum << '\n';
    delete[] nums;
    return 0;
}
