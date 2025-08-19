from langchain.agents import tool
from langchain.chains import LLMChain
from langchain.prompts import PromptTemplate
from langchain_openai import OpenAI
import os

class RemediationTools:
    def __init__(self):
        # Initialize with default OpenAI model
        self.llm = OpenAI(
            temperature=0,
            model_name="gpt-3.5-turbo-instruct"  # or another appropriate model
        )
    
    @tool
    def suggest_fix(self, cve: dict):
        """
        Generate remediation advice for a CVE.
        
        Args:
            cve: Dictionary containing CVE details with keys:
                 - cve_id: The CVE identifier
                 - description: Description of the vulnerability
                 - cvss_score: CVSS score (if available)
                 - affected_products: List of affected products/versions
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
        
        Format the response in clear, actionable steps.
        """)
        
        # Extract CVE details with defaults for missing fields
        cve_id = cve.get('cve_id', 'Unknown CVE')
        description = cve.get('description', 'No description available')
        cvss_score = cve.get('cvss_score', 'Not specified')
        affected_products = cve.get('affected_products', ['Not specified'])
        
        # Format affected products for display
        affected_str = "\n  - " + "\n  - ".join(affected_products) if isinstance(affected_products, list) else affected_products
        
        # Create and run the chain
        chain = LLMChain(llm=self.llm, prompt=prompt)
        return chain.run({
            'cve_id': cve_id,
            'description': description,
            'cvss_score': cvss_score,
            'affected_products': affected_str
        })