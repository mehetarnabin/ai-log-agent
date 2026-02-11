
def divide_by_zero():
    return 1 / 0

def sensitive_data_test():
    api_key = "sk-1234567890123456"
    email = "admin@ailogagent.com"
    print(f"Processing data for {email} with key {api_key}")
    divide_by_zero()

if __name__ == "__main__":
    try:
        sensitive_data_test()
    except Exception as e:
        import traceback
        traceback.print_exc()
