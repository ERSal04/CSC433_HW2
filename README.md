# CSC433_HW2
## Expository Questions and Responses

### Question 1:
**How do firewalls differentiate legitimate traffic from malicious DDoS traffic, and what are the limitations of a standard firewall in mitigating a large-scale, multi-vector DDoS attack?**
### Answer 1:
Firewalls can distinguish legitimate traffic from DDoS attacks by:
- Rate Limiting: You monitor connection attempts per source IP over time
- Pattern Recognition: Look for and identify anomlaous traffic patters like excessive half opened-connections
- Behavioral analysis: Compare traffic against baseline normal behavior
Some standard Firewall limitations may be:
- State table exhaustion: Large-scale SYN floods can overwhelm the firewall's connection tracking table
- Encrypted traffic: Cannot inspect encrypted payloads for application-layer attacks
- Distributed Sources: Simple IP-based blocking is ineffective against botnets with thousands of source IPs 

### Question 2:
**Beyond simple packet filtering, what advanced firewall configurations and integrated technologies are necessary to build a multi-layered defense that effectively protects against application-layer (Layer 7) DDoS attacks?**
### Answer 2:
A multi-layered defense against application-layer attacks requires some advanced and integrated configurations like:
- Deep Packet Inspection (DPI): Analyze HTTP/HTTPS headers and payloads for malicious patterns.
- Request Validation: Enforce propper HTTP protocol compliance and header completeness
- Challenge-response mechanisms: CAPTCHA or JavaScript challenges to verify human users
- Rate limiting at application level: Limit request per session, not just per IP
- Connection timeout tunning: Aggressive timeouts for slow or incomplete requests

### Question 3:
**In a modern, hybrid cloud environment, what firewall configuration strategies are necessary to protect both on-premises and cloud-hosted assets from DDoS attacks, and how can these protections be automated and integrated?**

### Answer 3:
Some configuration strategies may include stateful firewalls with DDoS mitigation modules, local traffic scrubbing for known attack patterns, and BGP-based traffic redirection to scrubbing centers during large-scale attacks. Integration and automation further strengthen these defenses by creating a unified management plan that centralizes policy enforcement across on-premises and cloud environments. Using API-driven configuration through Infrastructure as Code tools such as Terraform or CloudFormation ensures consistent rule deployment, while automated threat intelligence sharing allows for real-time blocklist synchronization. 
