from crew.cve_crew import create_crew
import asyncio
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

async def main():
    # Decide which LLM to use
    use_ollama = os.getenv("USE_OLLAMA", "true").lower() == "true"

    if use_ollama:
        # Force Ollama model
        llm_model = "ollama/llama3"
        print(f"⚡ Using Ollama model: {llm_model}")
        crew = create_crew("data/cve_sample", llm=llm_model)
    else:
        # Fall back to OpenAI if API key exists
        if not os.getenv("OPENAI_API_KEY"):
            raise ValueError("OPENAI_API_KEY not found in environment variables. Please set it in .env file.")
        print("⚡ Using OpenAI API")
        crew = create_crew("data/cve_sample")  # default (OpenAI)

    result = await crew.kickoff()
    print("\n\n=== FINAL RESULT ===")
    print(result)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except ValueError as e:
        print(f"Error: {e}")
        print("Please ensure you have a .env file with your OPENAI_API_KEY if using OpenAI")
        print("Or set USE_OLLAMA=true in your .env to use local Ollama")
