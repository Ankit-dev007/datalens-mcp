from fastmcp import FastMCP
from neo4j import GraphDatabase
import os
from dotenv import load_dotenv

load_dotenv()

# Initialize FastMCP Server
mcp = FastMCP("DataLens Compliance Intelligence")

# Neo4j Driver
min_uri = os.getenv("NEO4J_URI", "neo4j://localhost:7687")
user = os.getenv("NEO4J_USER", "neo4j")
password = os.getenv("NEO4J_PASSWORD", "12345678")
driver = GraphDatabase.driver(min_uri, auth=(user, password))

@mcp.tool()
def query_graph_by_pii_type(pii_type: str) -> str:
    """
    Finds where specific PII (e.g., 'aadhaar', 'pan', 'email') is stored.
    Returns a list of tables and files containing this PII.
    """
    query = """
    MATCH (t:Table)-[:HAS_COLUMN]->(c:Column)-[:IS_PII]->(p:PII {type: $pii_type})
    RETURN t.name AS location, "Table" AS source, c.name AS details
    UNION
    MATCH (f:File)-[:IS_PII]->(p:PII {type: $pii_type})
    RETURN f.path AS location, "File" AS source, "File Level" AS details
    """
    with driver.session() as session:
        result = session.run(query, pii_type=pii_type.lower())
        records = [dict(record) for record in result]
        if not records:
            return f"No {pii_type} found in the graph."
        return str(records)

@mcp.tool()
def trace_data_lineage(table_name: str) -> str:
    """
    Traces upstream sources and downstream consumers for a given table name.
    """
    query = """
    MATCH (t:Table {name: $table_name})
    OPTIONAL MATCH (upstream)-[:FLOWS_TO]->(t)
    OPTIONAL MATCH (t)-[:FLOWS_TO]->(downstream)
    RETURN 
        collect(DISTINCT upstream.name) as upstream_sources, 
        collect(DISTINCT downstream.name) as downstream_consumers
    """
    with driver.session() as session:
        result = session.run(query, table_name=table_name)
        record = result.single()
        if not record:
            return f"Table {table_name} not found."
        return f"Upstream: {record['upstream_sources']}, Downstream: {record['downstream_consumers']}"

@mcp.tool()
def get_processing_activities(status: str = "Active") -> str:
    """
    Retrieves a list of Processing Activities (ROPA) filtered by status.
    Default status is 'Active'.
    """
    query = """
    MATCH (a:ProcessingActivity)
    WHERE a.status = $status
    RETURN a.name, a.businessProcess, a.ownerUserId, a.riskScore
    """
    with driver.session() as session:
        result = session.run(query, status=status)
        records = [dict(record) for record in result]
        return str(records)

@mcp.tool()
def calculate_risk_score(volume: int, sensitivity: str, protection: str) -> dict:
    """
    Calculates DPDP Risk Score based on Volume, Sensitivity (Public/Internal/Sensitive/Critical), and Protection (Cleartext/Encrypted).
    """
    base_score = 0
    if sensitivity.lower() == "critical": base_score = 50
    elif sensitivity.lower() == "sensitive": base_score = 30
    elif sensitivity.lower() == "internal": base_score = 10
    
    vol_multiplier = 1
    if volume > 100000: vol_multiplier = 2
    elif volume > 10000: vol_multiplier = 1.5
    
    protection_factor = 1.0
    if protection.lower() == "encrypted": protection_factor = 0.5
    elif protection.lower() == "masked": protection_factor = 0.7
    
    final_score = base_score * vol_multiplier * protection_factor
    
    level = "Low"
    if final_score > 60: level = "High"
    elif final_score > 30: level = "Medium"
    
    return {
        "score": int(final_score),
        "level": level,
        "details": f"Base {base_score} * Vol {vol_multiplier} * Prot {protection_factor}"
    }

@mcp.tool()
def validate_dpia(activity_id: str) -> str:
    """
    Checks if a Data Protection Impact Assessment (DPIA) is required for a given activity.
    Logic: Required if Risk Score > 60 ('High' risk).
    """
    query = """
    MATCH (a:ProcessingActivity {activityId: $activityId})
    RETURN a.name, a.riskScore, a.dpiaStatus
    """
    with driver.session() as session:
        result = session.run(query, activityId=activity_id)
        record = result.single()
        
        if not record:
            return f"Activity {activity_id} not found."
            
        name = record["a.name"]
        score = record["a.riskScore"] or 0
        status = record["a.dpiaStatus"]
        
        required = score > 60
        compliance_check = "PASS"
        if required and status != "Completed":
            compliance_check = "FAIL - High Risk Activity requires DPIA"
        elif not required and status == "Required":
             compliance_check = "WARN - DPIA marked required but risk is low"

        return f"Activity: {name}, Risk: {score}, DPIA Status: {status}, Compliance: {compliance_check}"

@mcp.tool()
def restrict_node_access(node_name: str, node_type: str = "Table") -> str:
    """
    [REMEDIATION] Restricts access to a specific node (Table/File) by setting an 'access' property to 'Restricted'.
    Use this when high-risk PII is found in an unauthorized location.
    """
    label = "Table" if node_type.lower() == "table" else "File"
    query = f"""
    MATCH (n:{label}) WHERE n.{'name' if label=='Table' else 'path'} = $name
    SET n.access = 'Restricted', n.lastAudit = datetime()
    RETURN n.name, n.access
    """
    with driver.session() as session:
        result = session.run(query, name=node_name)
        record = result.single()
        if not record:
             return f"{label} '{node_name}' not found."
        return f"Successfully restricted access to {label} '{node_name}'."

@mcp.tool()
def update_retention_policy(activity_name: str, years: int) -> str:
    """
    [REMEDIATION] Updates the data retention period for a Processing Activity.
    """
    query = """
    MATCH (a:ProcessingActivity {name: $name})
    SET a.retentionPeriod = $years, a.lastUpdated = datetime()
    RETURN a.name, a.retentionPeriod
    """
    with driver.session() as session:
        result = session.run(query, name=activity_name, years=years)
        record = result.single()
        if not record:
            return f"Activity '{activity_name}' not found."
        return f"Updated retention policy for '{activity_name}' to {years} years."

if __name__ == "__main__":
    print("Starting DataLens FastMCP Server...")
    mcp.run()
