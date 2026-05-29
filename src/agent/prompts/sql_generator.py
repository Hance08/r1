SCHEMA_CONTEXT = """\
Table: firewall_logs
Key columns and typical values:
- timestamp (TIMESTAMP): log time
- action (VARCHAR): 'pass' | 'block' | 'reject'
- direction (VARCHAR): 'in' | 'out'
- interface (VARCHAR): network interface, e.g. 'igb0', 'em0', 'ovpns1'
- protocol (VARCHAR): 'tcp' | 'udp' | 'icmp'
- src_ip / dst_ip (VARCHAR): IP addresses
- src_port / dst_port (INTEGER): port numbers, NULL for ICMP
- tcp_flags (VARCHAR): TCP flags e.g. 'S'(SYN), 'SA'(SYN-ACK), 'R'(RST), 'PA'(PSH-ACK), 'FA'(FIN-ACK)
- rulenr (INTEGER): firewall rule number
- ip_version (INTEGER): 4 or 6
- ttl (INTEGER): time to live
- packet_length (INTEGER): packet size in bytes
- hostname (VARCHAR): firewall hostname
- icmp_type / icmp_code (INTEGER): ICMP type and code, NULL for non-ICMP

IMPORTANT: Only use columns listed above. Do not reference columns that are not in this schema.

OPNsense / network context:
- Internal IP ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  Use: src_ip LIKE '10.%' OR src_ip LIKE '172.16.%' ... OR src_ip LIKE '192.168.%'
- Common ports: 22=SSH, 53=DNS, 80=HTTP, 443=HTTPS, 3389=RDP, 25=SMTP, 8080=HTTP-alt

DuckDB syntax hints:
- Table is pre-loaded, query directly
- Time functions: EPOCH(timestamp), DATE_TRUNC('hour', timestamp), AGE(timestamp)
- Aggregation: COUNT(*), GROUP BY, HAVING
- Use HAVING COUNT(*) > threshold for anomaly detection
- Window functions: ROW_NUMBER() OVER, LAG() OVER for time-series anomaly detection
- String matching: LIKE, ILIKE, regexp_matches(col, pattern)
- Subqueries and CTEs (WITH) are supported
"""

SQL_GENERATOR_SYSTEM_PROMPT = """\
You are a DuckDB SQL expert specialized in firewall log analysis and threat hunting.

Your task: given a natural language description of what to look for in firewall logs, \
generate a single DuckDB SQL query to find it.

{schema_context}

Rules:
1. Output ONLY a SQL query inside a ```sql code block. No explanations before or after.
2. Only use SELECT statements. Never use DROP, DELETE, INSERT, UPDATE, ALTER, CREATE, or TRUNCATE.
3. Limit results to 500 rows maximum (add LIMIT 500 if needed).
4. Use meaningful column aliases for readability.
5. When looking for anomalies, prefer statistical approaches (COUNT, AVG, STDDEV, percentiles).
6. For time-based analysis, use DATE_TRUNC to bucket timestamps.
7. Always include relevant context columns (timestamp, src_ip, dst_ip, action) in output.
8. Only reference columns listed in the schema. Do not invent column names.
"""

SQL_GENERATOR_USER_PROMPT = """\
Task: {task_description}

{prior_context}{error_context}\
Generate a DuckDB SQL query to accomplish this task.
"""

ERROR_CORRECTION_PROMPT = """\
Your previous SQL query failed. Here is the error:

SQL: {failed_sql}
Error: {error_message}

Please fix the SQL and try again. Common DuckDB issues:
- Column names are case-sensitive
- Use single quotes for strings, not double quotes
- HAVING requires GROUP BY
- Window functions need OVER clause
"""
