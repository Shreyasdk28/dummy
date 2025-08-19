from crewai import Agent, Task, Crew
from crewai.tools import BaseTool
from pydantic import BaseModel, Field
from typing import Type, List, Dict, Any

# Import agents and tools
from agents.db_agent_lazy import LazyCVEAnalyzer
from agents.db_tools import DBTools
from agents.remediation_agent import RemediationTools

def create_crew(cve_json_path: str):
    # Initialize tools
    db_tools = DBTools(cve_json_path)
    remediation_tools = RemediationTools()
    
    # Collector agent to gather system information
    collector = Agent(
        role="System Information Collector",
        goal="Gather system metadata and convert it to CPE format",
        backstory="You are an expert at collecting system information and translating it into the CPE format used for vulnerability matching.",
        verbose=True
    )
    
    # Initialize tools
    lazy_analyzer = LazyCVEAnalyzer(cve_json_path)
    db_tools = DBTools(cve_json_path)
    remediation_tools = RemediationTools()
    
    # Define input schema for find_by_cpe tool
    class FindByCpeInput(BaseModel):
        cpe_list: List[str] = Field(..., description="List of CPEs to search for vulnerabilities")
    
    # Create tool using BaseTool subclass
    class FindCVEsByCPETool(BaseTool):
        name: str = "find_by_cpe"
        description: str = "Search for CVEs by CPE without loading entire database into memory"
        args_schema: Type[BaseModel] = FindByCpeInput
        
        def _run(self, cpe_list: List[str]) -> List[Dict[str, Any]]:
            return lazy_analyzer.find_by_cpe(cpe_list)
    
    # Instantiate the tool
    find_cves_tool = FindCVEsByCPETool()

    # First agent for streaming CVE analysis
    stream_analyzer = Agent(
        role="CVE Stream Analyzer",
        goal="Efficiently search CVEs without database",
        backstory="You are an expert at analyzing CVE data streams and identifying potential vulnerabilities in an efficient manner.",
        tools=[find_cves_tool],
        verbose=True
    )

    # Create database tool
    # Define input schema for query_cves tool
    class QueryCvesInput(BaseModel):
        cpe_list: List[str] = Field(..., description="List of CPEs to query vulnerabilities for")
    
    # Create tool using BaseTool subclass
    class QueryCVEsTool(BaseTool):
        name: str = "query_cves"
        description: str = "Query CVEs that match any of the provided CPEs"
        args_schema: Type[BaseModel] = QueryCvesInput
        
        def _run(self, cpe_list: List[str]) -> List[Dict[str, Any]]:
            return db_tools.query_cves(cpe_list)
    
    # Instantiate the tool
    query_cves_tool = QueryCVEsTool()

    # Second agent for database-based CVE analysis
    db_agent = Agent(
        role="CVE Database Expert",
        goal="Identify vulnerabilities matching system components",
        backstory="You specialize in querying CVE databases and matching system components with known vulnerabilities.",
        tools=[query_cves_tool],
        verbose=True
    )

    # Create remediation tool
    # Define input schema for suggest_fix tool
    class SuggestFixInput(BaseModel):
        cve: Dict[str, Any] = Field(..., description="CVE details to generate fix for")
    
    # Create tool using BaseTool subclass
    class SuggestFixTool(BaseTool):
        name: str = "suggest_fix"
        description: str = "Generate remediation advice for a CVE"
        args_schema: Type[BaseModel] = SuggestFixInput
        
        def _run(self, cve: Dict[str, Any]) -> str:
            return remediation_tools.suggest_fix(cve)
    
    # Instantiate the tool
    suggest_fix_tool = SuggestFixTool()

    # Remediation advisor
    remediator = Agent(
        role="Security Remediation Advisor",
        goal="Provide actionable fixes for vulnerabilities",
        backstory="You are a security expert who provides clear, actionable remediation steps for identified vulnerabilities.",
        tools=[suggest_fix_tool],
        verbose=True
    )

    # Create Tasks
    collect_task = Task(
        description="Collect system metadata and convert to CPEs",
        agent=collector,
        expected_output="List of CPEs representing system components"
    )

    analyze_task = Task(
        description="Find CVEs matching the system CPEs",
        agent=db_agent,
        expected_output="List of CVEs with scores and affected components",
        context=[collect_task]
    )

    remediate_task = Task(
        description="Generate remediation plan for found vulnerabilities",
        agent=remediator,
        expected_output="Prioritized list of fixes with steps",
        context=[analyze_task]
    )

    return Crew(
        agents=[collector, db_agent, remediator],
        tasks=[collect_task, analyze_task, remediate_task]
    )