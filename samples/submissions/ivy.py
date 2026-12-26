import sys

# Python 版插入排序（翻譯自同學的 C++）
def insertion_sort(a):
    for i in range(1, len(a)):
        key = a[i]
        j = i - 1
        while j >= 0 and a[j] > key:
            a[j + 1] = a[j]
            j -= 1
        a[j + 1] = key

def main():
    data = sys.stdin.read().split()
    if not data:
        return
    n = int(data[0])
    nums = list(map(int, data[1:1 + n]))
    total = sum(nums)
    insertion_sort(nums)
    print(" ".join(map(str, nums)))
    print(total)

main()
