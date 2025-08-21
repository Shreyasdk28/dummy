from crewai import Agent, Task, Crew
from crewai.tools import BaseTool
from pydantic import BaseModel, Field
from typing import Type, List, Dict, Any

# Import agents and tools
from agents.db_agent_lazy import LazyCVEAnalyzer
from agents.db_tools import DBTools
from agents.remediation_agent import RemediationTools

def create_crew(cve_json_path: str, llm: str = None):
    """
    Create the CVE Crew.
    :param cve_json_path: Path to the CVE data JSON file
    :param llm: (optional) Model string for LiteLLM, e.g., "ollama/llama3" or "gpt-4"
    """
    # Default to OpenAI GPT-4 if no model provided
    if llm is None:
        llm = "gpt-4"

    # Initialize tools
    db_tools = DBTools(cve_json_path)
    remediation_tools = RemediationTools()
    lazy_analyzer = LazyCVEAnalyzer(cve_json_path)

    # Collector agent
    collector = Agent(
        role="System Information Collector",
        goal="Gather system metadata and convert it to CPE format",
        backstory="You are an expert at collecting system information and translating it into the CPE format used for vulnerability matching.",
        verbose=True,
        llm=llm,
    )

    # Tool for streaming CVE analysis
    class FindByCpeInput(BaseModel):
        cpe_list: List[str] = Field(..., description="List of CPEs to search for vulnerabilities")

    
    
    class FindCVEsByCPETool(BaseTool):
        name: str = "find_by_cpe"
        description: str = "Search for CVEs by CPE without loading entire database into memory"
        args_schema: Type[BaseModel] = FindByCpeInput

        def _run(self, cpe_list: List[str]) -> List[Dict[str, Any]]:
            # lazy_analyzer.find_by_cpe already expects a list of strings
            return lazy_analyzer.find_by_cpe(cpe_list)
        
    find_cves_tool = FindCVEsByCPETool()

    stream_analyzer = Agent(
        role="CVE Stream Analyzer",
        goal="Efficiently search CVEs without database",
        backstory="You are an expert at analyzing CVE data streams and identifying potential vulnerabilities in an efficient manner.",
        tools=[find_cves_tool],
        verbose=True,
        llm=llm,
    )

    # Tool for database queries
    class QueryCvesInput(BaseModel):
        cpe_list: List[str] = Field(..., description="List of CPEs to query vulnerabilities for")

    class QueryCVEsTool(BaseTool):
        name: str = "query_cves"
        description: str = "Query CVEs that match any of the provided CPEs"
        args_schema: Type[BaseModel] = QueryCvesInput

        def _run(self, cpe_list: List[str]) -> List[Dict[str, Any]]:
            # db_tools.query_cves should accept the list directly, NOT wrapped again
            return db_tools.query_cves.invoke({"cpe_list": cpe_list})
            # if db_tools.query_cves is already a tool, you can even just do:
            # return db_tools.query_cves.invoke({"cpe_list": cpe_list})
            # or if it's a plain method: return db_tools.query_cves(cpe_list)


    query_cves_tool = QueryCVEsTool()

    db_agent = Agent(
        role="CVE Database Expert",
        goal="Identify vulnerabilities matching system components",
        backstory="You specialize in querying CVE databases and matching system components with known vulnerabilities.",
        tools=[query_cves_tool],
        verbose=True,
        llm=llm,
    )

    # Tool for remediation
    class SuggestFixInput(BaseModel):
        cve: Dict[str, Any] = Field(..., description="CVE details to generate fix for")

    class SuggestFixTool(BaseTool):
        name: str = "suggest_fix"
        description: str = "Generate remediation advice for a CVE"
        args_schema: Type[BaseModel] = SuggestFixInput

        def _run(self, cve: Dict[str, Any]) -> str:
            return remediation_tools.suggest_fix(cve)

    suggest_fix_tool = SuggestFixTool()

    remediator = Agent(
        role="Security Remediation Advisor",
        goal="Provide actionable fixes for vulnerabilities",
        backstory="You are a security expert who provides clear, actionable remediation steps for identified vulnerabilities.",
        tools=[suggest_fix_tool],
        verbose=True,
        llm=llm,
    )

    # Tasks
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
        agents=[collector, stream_analyzer, db_agent, remediator],
        tasks=[collect_task, analyze_task, remediate_task]
    )
