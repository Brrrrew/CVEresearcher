import os
import sys
import json
import logging
import argparse
import time
from datetime import datetime
from typing import Optional
from crewai import Agent, Task, Crew, Process, LLM
from crewai_tools import SerperDevTool, FileReadTool
from dotenv import load_dotenv

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cve_research.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()

def validate_environment():
    """Validate that all required environment variables are set."""
    required_keys = ["GOOGLE_API_KEY", "SERPER_API_KEY"]
    missing_keys = []
    
    for key in required_keys:
        if not os.environ.get(key):
            missing_keys.append(key)
    
    if missing_keys:
        error_msg = f"Missing required environment variables: {', '.join(missing_keys)}\n"
        error_msg += "Please create a .env file with the required API keys."
        logger.error(error_msg)
        raise ValueError(error_msg)
    
    logger.info("Environment variables validated successfully")

# Validate environment before proceeding
validate_environment()

# --- LLM Configuration (Updated for Modern CrewAI) ---
# CrewAI LLM class supports Gemini with "gemini/" prefix or direct model name
google_api_key = os.environ.get("GOOGLE_API_KEY")
serper_api_key = os.environ.get("SERPER_API_KEY")

try:
    # Try newer model first, fallback to alternatives if needed
    # Supported models: gemini-2.0-flash-001, gemini-1.5-pro, gemini-1.5-flash
    llm = LLM(
        model="gemini/gemini-2.0-flash-001",  # Default recommended model for CrewAI
        api_key=google_api_key
    )
    logger.info("LLM initialized successfully with Gemini 2.0 Flash")
except Exception as e:
    logger.warning(f"Failed to initialize with gemini-2.0-flash-001: {str(e)}")
    logger.info("Trying fallback model: gemini-1.5-pro")
    try:
        # Fallback to gemini-1.5-pro
        llm = LLM(
            model="gemini/gemini-1.5-pro",
            api_key=google_api_key
        )
        logger.info("LLM initialized successfully with Gemini 1.5 Pro (fallback)")
    except Exception as e2:
        logger.error(f"Failed to initialize LLM with fallback model: {str(e2)}")
        logger.error("Please check your GOOGLE_API_KEY and ensure it's valid")
        raise

# Tool Initialization with explicit API key handling
try:
    # SerperDevTool automatically reads from SERPER_API_KEY environment variable
    # Ensure the environment variable is set before initialization
    os.environ["SERPER_API_KEY"] = serper_api_key
    search_tool = SerperDevTool()
    logger.info("Search tool (SerperDevTool) initialized successfully")
except Exception as e:
    logger.error(f"Failed to initialize search tool: {str(e)}")
    logger.error("Please ensure SERPER_API_KEY is set correctly in your .env file")
    raise

# File tool for inventory reading
inventory_path = './inventory.json'
if not os.path.exists(inventory_path):
    logger.warning(f"Inventory file not found at {inventory_path}. Creating empty inventory.")
    with open(inventory_path, 'w') as f:
        json.dump([], f)

file_tool = FileReadTool(file_path=inventory_path)
logger.info(f"File tool initialized with inventory: {inventory_path}")

def create_security_crew(cve_id: str) -> Crew:
    """
    Constructs the CrewAI agents and tasks for CVE triage.
    
    Args:
        cve_id: The CVE identifier to analyze (e.g., "CVE-2021-41773")
    
    Returns:
        A configured Crew instance ready for execution
    """
    logger.info(f"Creating security crew for {cve_id}")
    
    # --- Agents ---
    
    researcher = Agent(
        role='Senior Threat Intelligence Analyst',
        goal='Analyze CVE exploitation status (PoC availability, in-the-wild usage, exploit maturity).',
        backstory=(
            "You are an expert in OSINT (Open Source Intelligence) and vulnerability research. "
            "You have years of experience tracking cyber threats and analyzing exploit code. "
            "Your research focuses on actionable threat intelligence that helps organizations "
            "understand the real-world risk of vulnerabilities beyond CVSS scores."
        ),
        tools=[search_tool],
        llm=llm,
        verbose=True,
        allow_delegation=False
    )

    auditor = Agent(
        role='Infrastructure Security Auditor',
        goal='Correlate CVE requirements with internal asset inventory and identify exposure.',
        backstory=(
            "You are responsible for asset management and security auditing in a large organization. "
            "You maintain comprehensive inventory databases and understand the network topology. "
            "Your expertise lies in identifying which assets are vulnerable and assessing their "
            "exposure level (public-facing vs internal-only)."
        ),
        tools=[file_tool],
        llm=llm,
        verbose=True,
        allow_delegation=False
    )

    risk_manager = Agent(
        role='Vulnerability Risk Manager',
        goal='Synthesize findings into a comprehensive risk context report with actionable recommendations.',
        backstory=(
            "You are a senior security risk manager who evaluates vulnerabilities using the "
            "SSVC (Stakeholder-Specific Vulnerability Categorization) methodology. "
            "You excel at weighing multiple factors: exploitability, exposure, business impact, "
            "and remediation cost. Your recommendations directly influence patching priorities."
        ),
        llm=llm,
        verbose=True,
        allow_delegation=False
    )

    # --- Tasks ---

    task_research = Task(
        description=(
            f'Investigate {cve_id} comprehensively. Research:\n'
            '1. CVE details (description, affected products/versions, CVSS score)\n'
            '2. Proof-of-Concept (PoC) exploit availability (GitHub, Exploit-DB, etc.)\n'
            '3. Active exploitation reports (security advisories, threat intelligence feeds)\n'
            '4. Exploit complexity and requirements\n'
            '5. Timeline of when exploitation began\n\n'
            'Provide a detailed exploitability status summary with evidence sources.'
        ),
        expected_output='A detailed markdown report containing exploitability status, PoC availability, active exploitation status, and relevant sources/links.',
        agent=researcher,
        context=[]
    )

    task_audit = Task(
        description=(
            f'Analyze the inventory.json file to identify assets potentially affected by {cve_id}.\n'
            'For each potentially vulnerable asset, report:\n'
            '1. Hostname and IP address\n'
            '2. Software/version information\n'
            '3. Network exposure status (Public/Private)\n'
            '4. Whether the asset matches the CVE requirements\n\n'
            'If no vulnerable assets are found, clearly state that. Be thorough and accurate.'
        ),
        expected_output='A markdown formatted list of affected assets with network context, or a clear statement if no assets are affected.',
        agent=auditor,
        context=[task_research]
    )

    task_assess = Task(
        description=(
            'Generate a comprehensive Risk Contextualization Report based on all findings.\n\n'
            'The report should include:\n'
            '1. Executive Summary (2-3 sentences)\n'
            '2. Risk Level Assessment (Critical/High/Medium/Low with justification)\n'
            '3. Key Findings Summary\n'
            '4. Affected Assets Overview\n'
            '5. Exploitation Timeline and Current Status\n'
            '6. Recommendation (Immediate Patch / Scheduled Patch / Deferred / Monitor)\n'
            '7. Remediation Steps (if applicable)\n'
            '8. Additional Notes\n\n'
            'Apply SSVC methodology: weigh exploitability (from research) against exposure (from audit). '
            'Be decisive and provide clear, actionable guidance.'
        ),
        expected_output='A comprehensive markdown formatted risk report ready for security teams and management.',
        agent=risk_manager,
        context=[task_research, task_audit]
    )

    crew = Crew(
        agents=[researcher, auditor, risk_manager],
        tasks=[task_research, task_audit, task_assess],
        process=Process.sequential,
        verbose=True
    )
    
    logger.info("Security crew created successfully")
    return crew

def save_report(cve_id: str, report_content: str, output_dir: str = "./reports"):
    """Save the risk assessment report to a file."""
    os.makedirs(output_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{output_dir}/{cve_id}_{timestamp}.md"
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(f"# CVE Risk Assessment Report\n\n")
        f.write(f"**CVE ID:** {cve_id}\n")
        f.write(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        f.write("---\n\n")
        f.write(str(report_content))
    
    logger.info(f"Report saved to: {filename}")
    return filename

def main():
    """Main entry point for the CVE research tool."""
    parser = argparse.ArgumentParser(
        description="Automated CVE Risk Assessment Tool using Agentic AI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py CVE-2021-41773
  python main.py CVE-2021-41773 --output-dir ./my_reports
  python main.py CVE-2021-41773 --no-save
        """
    )
    parser.add_argument(
        "cve_id",
        help="CVE identifier to analyze (e.g., CVE-2021-41773)"
    )
    parser.add_argument(
        "--output-dir",
        default="./reports",
        help="Directory to save reports (default: ./reports)"
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Don't save the report to a file"
    )
    
    args = parser.parse_args()
    target_cve = args.cve_id.upper()  # Normalize CVE ID format
    
    # Validate CVE ID format (basic check)
    if not target_cve.startswith("CVE-") or len(target_cve.split("-")) < 3:
        logger.error(f"Invalid CVE ID format: {target_cve}. Expected format: CVE-YYYY-NNNNN")
        sys.exit(1)
    
    print(f"\n{'='*60}")
    print(f"  CVE Risk Assessment Tool")
    print(f"{'='*60}")
    print(f"Target CVE: {target_cve}")
    print(f"Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    
    logger.info(f"Starting triage for {target_cve}")
    
    try:
        # Create and execute crew with retry logic
        crew = create_security_crew(target_cve)
        
        max_retries = 3
        retry_delay = 5  # seconds
        
        for attempt in range(1, max_retries + 1):
            try:
                logger.info(f"Executing crew (attempt {attempt}/{max_retries})")
                result = crew.kickoff()
                break  # Success, exit retry loop
            except Exception as e:
                if attempt < max_retries:
                    logger.warning(f"Attempt {attempt} failed: {str(e)}")
                    logger.info(f"Retrying in {retry_delay} seconds...")
                    time.sleep(retry_delay)
                else:
                    # Last attempt failed, re-raise the exception
                    logger.error(f"All {max_retries} attempts failed")
                    raise
        
        # Display results
        print("\n\n" + "="*60)
        print("  RISK ASSESSMENT REPORT")
        print("="*60 + "\n")
        print(result)
        print("\n" + "="*60 + "\n")
        
        # Save report if requested
        if not args.no_save:
            report_file = save_report(target_cve, result, args.output_dir)
            print(f"✅ Report saved to: {report_file}\n")
        
        logger.info(f"Successfully completed triage for {target_cve}")
        
    except KeyboardInterrupt:
        logger.warning("Process interrupted by user")
        print("\n\n⚠️  Process interrupted by user. Exiting...")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Error during crew execution: {str(e)}", exc_info=True)
        print(f"\n\n❌ Error: {str(e)}")
        print("Check cve_research.log for detailed error information.")
        sys.exit(1)

if __name__ == "__main__":
    main()
