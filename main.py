from crew.cve_crew import create_crew
import asyncio
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Verify OPENAI_API_KEY is set
if not os.getenv('OPENAI_API_KEY'):
    raise ValueError("OPENAI_API_KEY not found in environment variables. Please set it in .env file.")

async def main():
    crew = create_crew("data/cve_sample")
    result = await crew.kickoff()
    print("\n\n=== FINAL RESULT ===")
    print(result)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except ValueError as e:
        print(f"Error: {e}")
        print("Please ensure you have a .env file with your OPENAI_API_KEY")
        print("Example .env file content:")
        print("OPENAI_API_KEY=your-api-key-here")