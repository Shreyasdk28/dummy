# agents/remediation_agent.py
from langchain.agents import tool
from langchain.chains import LLMChain
from langchain.prompts import PromptTemplate
from langchain_ollama.llms import OllamaLLM
import os, traceback

class RemediationTools:
    def __init__(self, model_name=None):
        # Use env var or fallback
        self.model_name = model_name or os.getenv("OLLAMA_MODEL", "llama3")
        self.llm = OllamaLLM(
            model=self.model_name,
            temperature=0,
            base_url=os.getenv("OLLAMA_API_URL", "http://localhost:11434")
        )

    @tool("suggest_fix")
    def suggest_fix(self, cve: dict):
        """
        Generate remediation advice for a CVE.
        Args:
            cve: Dictionary with keys:
                - cve_id
                - description
                - cvss_score
                - affected_products (list)
        """
        prompt = PromptTemplate.from_template("""
        Given the following CVE details:

        CVE ID: {cve_id}
        CVSS Score: {cvss_score}
        Description: {description}
        Affected Products: {affected_products}

        Please provide:
        1. A brief summary of the vulnerability
        2. Three prioritized remediation steps in order of effectiveness
        3. Any workarounds if available
        4. Links to patches or updates if available

        Respond in clear, actionable steps.
        """)

        # Extract CVE details
        cve_id = cve.get("cve_id", "Unknown CVE").strip()
        description = cve.get("description", "No description available").strip()
        cvss_score = cve.get("cvss_score", "Not specified")
        affected_products = cve.get("affected_products", ["Not specified"])

        # Format products
        affected_str = "\n  - " + "\n  - ".join(affected_products) if isinstance(affected_products, list) else str(affected_products)

        # Create chain
        chain = LLMChain(llm=self.llm, prompt=prompt)
        try:
            response = chain.run({
                "cve_id": cve_id,
                "description": description[:1500],  # trim long desc
                "cvss_score": cvss_score,
                "affected_products": affected_str
            })
            return response
        except Exception as e:
            return f"Error generating remediation advice: {e}\n{traceback.format_exc()}"
