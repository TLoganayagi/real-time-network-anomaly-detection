import sys, os, asyncio, traceback

sys.path.insert(0, os.path.abspath('.'))

async def run():
    try:
        from api.main import health_check
        print('Imported health_check')
        res = await health_check()
        print('health_check result:', res)
    except Exception as e:
        print('Exception while running health_check:')
        traceback.print_exc()

if __name__ == '__main__':
    asyncio.run(run())
