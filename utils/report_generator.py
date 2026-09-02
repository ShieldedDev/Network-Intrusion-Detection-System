"""
Professional PDF Report Generator for NIDS Alerts

Generates SOC-grade security reports with:
- Executive summary
- Alert details with severity indicators
- Technical analysis
- Remediation recommendations
- System statistics
- Professional formatting
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, KeepTogether
)
from reportlab.pdfgen import canvas
from datetime import datetime
import io


class ReportGenerator:
    """
    Professional PDF report generator for security alerts.
    
    Generates comprehensive security reports suitable for:
    - SOC analysts
    - Security managers
    - Compliance audits
    - Incident documentation
    """
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
        
        # Severity color mapping (professional, muted)
        self.severity_colors = {
            'CRITICAL': colors.HexColor('#dc2626'),
            'HIGH': colors.HexColor('#ea580c'),
            'MEDIUM': colors.HexColor('#d97706'),
            'LOW': colors.HexColor('#65a30d')
        }
        
        # Remediation recommendations by attack type
        self.remediation_steps = {
            'TCP SYN Scan': [
                'Enable SYN flood protection on firewalls and load balancers',
                'Implement rate limiting for new connections from single sources',
                'Configure IDS/IPS rules to detect and block scanning behavior',
                'Review firewall rules to minimize exposed services',
                'Consider deploying honeypots to detect reconnaissance activity'
            ],
            'TCP Connect Scan': [
                'Minimize exposed services and close unnecessary ports',
                'Implement connection rate limiting per source IP',
                'Deploy Web Application Firewall (WAF) for web services',
                'Enable logging for all connection attempts',
                'Review and update access control lists (ACLs)'
            ],
            'TCP FIN Scan': [
                'Enable advanced firewall rules to detect RFC violations',
                'Deploy NIDS/NIPS with stealth scan detection',
                'Implement packet normalization at network edge',
                'Review and harden network segmentation',
                'Monitor for follow-up exploitation attempts'
            ],
            'TCP NULL Scan': [
                'Configure firewalls to drop packets with no flags set',
                'Enable deep packet inspection (DPI)',
                'Implement anomaly-based detection systems',
                'Review network architecture for defense-in-depth',
                'Conduct security audit of exposed services'
            ],
            'TCP XMAS Scan': [
                'Deploy stateful firewall inspection',
                'Enable IDS signatures for XMAS scan patterns',
                'Implement network segmentation to limit scan scope',
                'Review and minimize attack surface',
                'Monitor for subsequent targeted attacks'
            ],
            'UDP Scan': [
                'Implement rate limiting for ICMP unreachable messages',
                'Close unnecessary UDP services',
                'Deploy application-aware firewalls',
                'Enable UDP flood protection',
                'Review DNS and NTP server configurations'
            ],
            'OS Fingerprinting': [
                'Implement OS fingerprint obfuscation techniques',
                'Normalize TTL values at network edge',
                'Deploy honeypots to misdirect attackers',
                'Harden systems according to CIS benchmarks',
                'Monitor for follow-up targeted exploitation'
            ],
            'TCP SYN Flood': [
                'CRITICAL: Enable SYN cookies on affected systems',
                'Implement upstream ISP-level DDoS mitigation',
                'Deploy load balancers with SYN flood protection',
                'Increase TCP backlog queue size temporarily',
                'Contact ISP for traffic scrubbing if attack persists',
                'Document incident for law enforcement if needed'
            ],
            'UDP Flood': [
                'CRITICAL: Implement rate limiting at network edge',
                'Enable anti-DDoS protection from CDN/ISP',
                'Block amplification attack sources (DNS, NTP)',
                'Deploy stateful firewall with UDP flood protection',
                'Consider temporary service degradation to maintain availability',
                'Coordinate with upstream providers for traffic filtering'
            ],
            'ICMP Flood': [
                'CRITICAL: Rate limit or block ICMP at edge router',
                'Implement upstream filtering with ISP',
                'Deploy DDoS mitigation service',
                'Increase ICMP processing capacity temporarily',
                'Monitor system resources for exhaustion',
                'Document attack for incident response'
            ],
            'HTTP Flood': [
                'CRITICAL: Deploy Web Application Firewall (WAF)',
                'Enable rate limiting and connection throttling',
                'Implement JavaScript/CAPTCHA challenge for suspicious traffic',
                'Use CDN with DDoS protection (Cloudflare, Akamai)',
                'Scale backend infrastructure if possible',
                'Analyze traffic patterns for botnet signatures',
                'Consider temporary IP blocking for confirmed attack sources'
            ],
            'Distributed Denial of Service (DDoS)': [
                'CRITICAL: Activate DDoS mitigation service immediately',
                'Contact ISP for upstream traffic scrubbing',
                'Implement geo-blocking for attack source regions',
                'Deploy additional network capacity if possible',
                'Enable all available anti-DDoS features',
                'Document all attack sources for law enforcement',
                'Prepare incident response plan and stakeholder communication',
                'Consider engaging professional DDoS mitigation service'
            ],
            'SSH Brute Force': [
                'Immediately disable password authentication (use key-based)',
                'Implement fail2ban or similar IP blocking',
                'Change SSH port from default (22)',
                'Enable multi-factor authentication (MFA)',
                'Restrict SSH access to specific IP ranges',
                'Implement account lockout policies',
                'Review logs for successful compromises',
                'Rotate credentials if any compromise suspected'
            ],
            'FTP Brute Force': [
                'Migrate to SFTP or FTPS immediately',
                'Implement IP whitelisting for FTP access',
                'Enable account lockout after failed attempts',
                'Use strong password policies',
                'Consider disabling FTP entirely if not required',
                'Monitor for successful authentication after attempts',
                'Review all FTP user accounts and permissions'
            ],
            'RDP Brute Force': [
                'Enable Network Level Authentication (NLA)',
                'Implement account lockout policies',
                'Use strong password requirements',
                'Enable multi-factor authentication',
                'Restrict RDP access to VPN only',
                'Change default RDP port (3389)',
                'Deploy Remote Desktop Gateway',
                'Monitor for successful logins from unusual locations',
                'Review Windows Event Logs for compromises'
            ],
            'Slowloris Attack': [
                'Configure web server connection timeouts (reduce to 10-20s)',
                'Implement connection limits per source IP',
                'Deploy reverse proxy with Slowloris protection',
                'Enable ModSecurity or similar WAF module',
                'Increase MaxClients/worker_connections if possible',
                'Implement rate limiting middleware',
                'Consider using async/event-driven web servers (nginx, Apache Event MPM)',
                'Block attacking IPs at firewall level'
            ],
            'ARP Spoofing': [
                'Enable Dynamic ARP Inspection (DAI) on switches',
                'Implement static ARP entries for critical systems',
                'Deploy 802.1X port authentication',
                'Enable DHCP Snooping',
                'Implement network segmentation (VLANs)',
                'Deploy endpoint protection with ARP spoofing detection',
                'Monitor for man-in-the-middle attack indicators',
                'Review network access logs for unauthorized devices'
            ]
        }
    
    def _setup_custom_styles(self):
        """Setup custom paragraph styles for professional report."""
        
        # Title style
        self.styles.add(ParagraphStyle(
            name='ReportTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a2027'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#2d3748'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold'
        ))
        
        # Subsection header
        self.styles.add(ParagraphStyle(
            name='SubsectionHeader',
            parent=self.styles['Heading3'],
            fontSize=12,
            textColor=colors.HexColor('#4a5568'),
            spaceAfter=8,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        ))
        
        # Alert title
        self.styles.add(ParagraphStyle(
            name='AlertTitle',
            parent=self.styles['Normal'],
            fontSize=11,
            textColor=colors.HexColor('#1a2027'),
            fontName='Helvetica-Bold',
            spaceAfter=6
        ))
        
        # Body text
        self.styles.add(ParagraphStyle(
            name='ReportBody',
            parent=self.styles['Normal'],
            fontSize=10,
            textColor=colors.HexColor('#2d3748'),
            alignment=TA_JUSTIFY,
            spaceAfter=6
        ))
        
        # Code/Technical
        self.styles.add(ParagraphStyle(
            name='Technical',
            parent=self.styles['Code'],
            fontSize=9,
            textColor=colors.HexColor('#1e40af'),
            fontName='Courier',
            leftIndent=20,
            spaceAfter=6
        ))
    
    def generate_alert_report(self, alerts, capture_stats, detection_stats, 
                             alert_stats, time_range_hours=24):
        """
        Generate comprehensive PDF security report.
        
        Args:
            alerts: List of alert dictionaries
            capture_stats: Capture statistics dictionary
            detection_stats: Detection engine statistics
            alert_stats: Alert statistics by severity/type
            time_range_hours: Time range covered by report
            
        Returns:
            BytesIO buffer containing PDF
        """
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        story = []
        
        # === COVER PAGE ===
        story.extend(self._generate_cover_page(time_range_hours))
        story.append(PageBreak())
        
        # === EXECUTIVE SUMMARY ===
        story.extend(self._generate_executive_summary(
            alerts, alert_stats, capture_stats, detection_stats, time_range_hours
        ))
        story.append(PageBreak())
        
        # === SYSTEM OVERVIEW ===
        story.extend(self._generate_system_overview(
            capture_stats, detection_stats
        ))
        story.append(Spacer(1, 20))
        
        # === ALERT ANALYSIS ===
        story.extend(self._generate_alert_analysis(
            alerts, alert_stats
        ))
        
        # === DETAILED ALERTS ===
        if alerts:
            story.append(PageBreak())
            story.extend(self._generate_detailed_alerts(alerts))
        
        # === RECOMMENDATIONS ===
        story.append(PageBreak())
        story.extend(self._generate_recommendations(alerts))
        
        # Build PDF
        doc.build(story)
        buffer.seek(0)
        return buffer
    
    def _generate_cover_page(self, time_range_hours):
        """Generate professional cover page."""
        elements = []
        
        elements.append(Spacer(1, 2*inch))
        
        # Title
        elements.append(Paragraph(
            "NETWORK INTRUSION DETECTION SYSTEM",
            self.styles['ReportTitle']
        ))
        elements.append(Spacer(1, 0.2*inch))
        
        # Subtitle
        elements.append(Paragraph(
            "Security Analysis Report",
            self.styles['Heading2']
        ))
        elements.append(Spacer(1, 0.5*inch))
        
        # Report metadata
        metadata = [
            ['Report Generated:', datetime.now().strftime('%B %d, %Y at %H:%M:%S')],
            ['Analysis Period:', f'Last {time_range_hours} hours'],
            ['Classification:', 'CONFIDENTIAL - Internal Use Only'],
            ['Report Type:', 'Automated Security Analysis']
        ]
        
        table = Table(metadata, colWidths=[2*inch, 3.5*inch])
        table.setStyle(TableStyle([
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#2d3748')),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ]))
        elements.append(table)
        
        elements.append(Spacer(1, 1*inch))
        
        # Disclaimer
        disclaimer = """
        <para alignment="center">
        <font size="9" color="#6b7280">
        This report contains sensitive security information and is intended for authorized personnel only.
        Distribution of this report should be limited to individuals with a need-to-know basis.
        </font>
        </para>
        """
        elements.append(Paragraph(disclaimer, self.styles['Normal']))
        
        return elements
    
    def _generate_executive_summary(self, alerts, alert_stats, 
                                    capture_stats, detection_stats, time_range_hours):
        """Generate executive summary section."""
        elements = []
        
        elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        elements.append(Spacer(1, 12))
        
        # Key findings
        total_alerts = alert_stats.get('total', 0)
        critical_count = alert_stats.get('by_severity', {}).get('CRITICAL', 0)
        high_count = alert_stats.get('by_severity', {}).get('CRITICAL', 0)
        
        summary_text = f"""
        This report provides a comprehensive analysis of network security events detected 
        over the past {time_range_hours} hours. The Network Intrusion Detection System (NIDS) 
        analyzed {capture_stats.get('total_packets', 0):,} packets and generated 
        {total_alerts} security alerts across various threat categories.
        """
        
        elements.append(Paragraph(summary_text, self.styles['ReportBody']))
        elements.append(Spacer(1, 12))
        
        # Key Metrics
        elements.append(Paragraph("Key Findings", self.styles['SubsectionHeader']))
        
        if critical_count > 0:
            elements.append(Paragraph(
                f"⚠️ <b>CRITICAL:</b> {critical_count} critical severity alerts requiring immediate attention",
                self.styles['ReportBody']
            ))
        
        if high_count > 0:
            elements.append(Paragraph(
                f"⚠️ <b>HIGH:</b> {high_count} high severity alerts requiring prompt investigation",
                self.styles['ReportBody']
            ))
        
        if total_alerts == 0:
            elements.append(Paragraph(
                "✓ <b>No security alerts</b> were generated during this period, indicating normal network operation.",
                self.styles['ReportBody']
            ))
        
        elements.append(Spacer(1, 12))
        
        # Alert distribution table
        if total_alerts > 0:
            severity_data = [
                ['Severity Level', 'Count', 'Percentage'],
                ['CRITICAL', 
                 str(alert_stats.get('by_severity', {}).get('CRITICAL', 0)),
                 f"{(alert_stats.get('by_severity', {}).get('CRITICAL', 0) / total_alerts * 100):.1f}%"],
                ['HIGH',
                 str(alert_stats.get('by_severity', {}).get('HIGH', 0)),
                 f"{(alert_stats.get('by_severity', {}).get('HIGH', 0) / total_alerts * 100):.1f}%"],
                ['MEDIUM',
                 str(alert_stats.get('by_severity', {}).get('MEDIUM', 0)),
                 f"{(alert_stats.get('by_severity', {}).get('MEDIUM', 0) / total_alerts * 100):.1f}%"],
                ['LOW',
                 str(alert_stats.get('by_severity', {}).get('LOW', 0)),
                 f"{(alert_stats.get('by_severity', {}).get('LOW', 0) / total_alerts * 100):.1f}%"],
            ]
            
            table = Table(severity_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f3f4f6')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1f2937')),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9fafb')]),
            ]))
            elements.append(table)
        
        return elements
    
    def _generate_system_overview(self, capture_stats, detection_stats):
        """Generate system overview section."""
        elements = []
        
        elements.append(Paragraph("System Overview", self.styles['SectionHeader']))
        elements.append(Spacer(1, 12))
        
        # Statistics table
        stats_data = [
            ['Metric', 'Value'],
            ['Total Packets Analyzed', f"{capture_stats.get('total_packets', 0):,}"],
            ['TCP Packets', f"{capture_stats.get('tcp_packets', 0):,}"],
            ['UDP Packets', f"{capture_stats.get('udp_packets', 0):,}"],
            ['ICMP Packets', f"{capture_stats.get('icmp_packets', 0):,}"],
            ['ARP Packets', f"{capture_stats.get('arp_packets', 0):,}"],
            ['Alerts Generated', f"{detection_stats.get('alerts_generated', 0):,}"],
        ]
        
        table = Table(stats_data, colWidths=[3*inch, 2*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f3f4f6')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1f2937')),
            ('ALIGN', (0, 0), (0, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'RIGHT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9fafb')]),
        ]))
        elements.append(table)
        
        return elements
    
    def _generate_alert_analysis(self, alerts, alert_stats):
        """Generate alert analysis section."""
        elements = []
        
        elements.append(Paragraph("Alert Analysis", self.styles['SectionHeader']))
        elements.append(Spacer(1, 12))
        
        if not alerts:
            elements.append(Paragraph(
                "No security alerts were generated during the analysis period. "
                "This indicates normal network operation with no detected threats.",
                self.styles['ReportBody']
            ))
            return elements
        
        # Top attack types
        attack_types = alert_stats.get('by_attack_type', [])
        if attack_types:
            elements.append(Paragraph("Top Attack Types", self.styles['SubsectionHeader']))
            
            attack_data = [['Attack Type', 'Count', 'Severity']]
            for attack in attack_types[:10]:  # Top 10
                # Determine typical severity for this attack type
                attack_alerts = [a for a in alerts if a['attack_type'] == attack['attack_type']]
                typical_severity = attack_alerts[0]['severity'] if attack_alerts else 'MEDIUM'
                
                attack_data.append([
                    attack['attack_type'],
                    str(attack['count']),
                    typical_severity
                ])
            
            table = Table(attack_data, colWidths=[3*inch, 1*inch, 1.5*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f3f4f6')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.HexColor('#1f2937')),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('ALIGN', (1, 0), (1, -1), 'CENTER'),
                ('ALIGN', (2, 0), (2, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e5e7eb')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9fafb')]),
            ]))
            elements.append(table)
        
        return elements
    
    def _generate_detailed_alerts(self, alerts):
        """Generate detailed alert section with individual alert cards."""
        elements = []
        
        elements.append(Paragraph("Detailed Alert Analysis", self.styles['SectionHeader']))
        elements.append(Spacer(1, 12))
        
        for i, alert in enumerate(alerts[:50], 1):  # Limit to 50 most recent
            alert_elements = []
            
            # Alert header
            severity = alert.get('severity', 'MEDIUM')
            severity_color = self.severity_colors.get(severity, colors.grey)
            
            alert_header = f"""
            <para>
            <font size="11"><b>Alert #{i}: {alert.get('attack_type', 'Unknown Attack')}</b></font>
            </para>
            """
            alert_elements.append(Paragraph(alert_header, self.styles['Normal']))
            
            # Alert details table
            timestamp = datetime.fromtimestamp(alert['timestamp']).strftime('%Y-%m-%d %H:%M:%S')
            
            details_data = [
                ['Severity', severity],
                ['Timestamp', timestamp],
                ['Source IP', alert.get('src_ip', 'N/A')],
                ['Destination IP', alert.get('dst_ip', 'N/A')],
                ['Status', 'Resolved' if alert.get('acknowledged') else 'Active'],
            ]
            
            if alert.get('src_port'):
                details_data.append(['Source Port', str(alert['src_port'])])
            if alert.get('dst_port'):
                details_data.append(['Destination Port', str(alert['dst_port'])])
            
            table = Table(details_data, colWidths=[1.5*inch, 4*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f9fafb')),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('TEXTCOLOR', (0, 0), (0, -1), colors.HexColor('#4a5568')),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e5e7eb')),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
                ('RIGHTPADDING', (0, 0), (-1, -1), 8),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ]))
            
            # Add severity color indicator
            if severity in ['CRITICAL', 'HIGH']:
                table.setStyle(TableStyle([
                    ('BACKGROUND', (1, 0), (1, 0), colors.HexColor('#fee2e2')),
                    ('TEXTCOLOR', (1, 0), (1, 0), severity_color),
                    ('FONTNAME', (1, 0), (1, 0), 'Helvetica-Bold'),
                ]))
            
            alert_elements.append(table)
            alert_elements.append(Spacer(1, 8))
            
            # Description
            alert_elements.append(Paragraph(
                f"<b>Description:</b> {alert.get('description', 'No description available')}",
                self.styles['ReportBody']
            ))
            alert_elements.append(Spacer(1, 6))
            
            # Technical details
            if alert.get('details'):
                alert_elements.append(Paragraph(
                    f"<b>Technical Analysis:</b> {alert['details']}",
                    self.styles['ReportBody']
                ))
                alert_elements.append(Spacer(1, 6))
            
            # Remediation
            remediation = self.remediation_steps.get(alert.get('attack_type'))
            if remediation:
                alert_elements.append(Paragraph(
                    "<b>Recommended Actions:</b>",
                    self.styles['SubsectionHeader']
                ))
                for step in remediation[:5]:  # Top 5 recommendations
                    alert_elements.append(Paragraph(
                        f"• {step}",
                        self.styles['ReportBody']
                    ))
            
            alert_elements.append(Spacer(1, 20))
            
            # Keep alert together on same page if possible
            elements.append(KeepTogether(alert_elements))
        
        return elements
    
    def _generate_recommendations(self, alerts):
        """Generate security recommendations section."""
        elements = []
        
        elements.append(Paragraph("Security Recommendations", self.styles['SectionHeader']))
        elements.append(Spacer(1, 12))
        
        if not alerts:
            general_recommendations = [
                "Maintain current security posture with regular monitoring",
                "Continue scheduled vulnerability assessments",
                "Review and update security policies quarterly",
                "Conduct security awareness training for staff",
                "Test incident response procedures regularly"
            ]
            
            for rec in general_recommendations:
                elements.append(Paragraph(f"• {rec}", self.styles['ReportBody']))
                elements.append(Spacer(1, 4))
            
            return elements
        
        # Aggregate unique recommendations
        all_remediation = set()
        attack_types = set()
        
        for alert in alerts:
            attack_type = alert.get('attack_type')
            attack_types.add(attack_type)
            remediation = self.remediation_steps.get(attack_type, [])
            all_remediation.update(remediation[:3])  # Top 3 from each
        
        # Priority recommendations
        elements.append(Paragraph("Priority Actions", self.styles['SubsectionHeader']))
        
        priority_text = """
        Based on the detected threats, the following actions should be taken immediately
        to strengthen network security posture and mitigate identified risks:
        """
        elements.append(Paragraph(priority_text, self.styles['ReportBody']))
        elements.append(Spacer(1, 12))
        
        for i, rec in enumerate(sorted(all_remediation)[:10], 1):
            elements.append(Paragraph(
                f"{i}. {rec}",
                self.styles['ReportBody']
            ))
            elements.append(Spacer(1, 4))
        
        elements.append(Spacer(1, 12))
        
        # General recommendations
        elements.append(Paragraph("General Security Enhancements", self.styles['SubsectionHeader']))
        
        general = [
            "Implement network segmentation to limit lateral movement",
            "Deploy multi-factor authentication (MFA) across all services",
            "Conduct regular security audits and penetration testing",
            "Establish incident response procedures and communication plans",
            "Maintain offline backups for critical systems",
            "Review and update firewall rules quarterly",
            "Enable comprehensive logging and SIEM integration",
            "Provide ongoing security awareness training"
        ]
        
        for rec in general:
            elements.append(Paragraph(f"• {rec}", self.styles['ReportBody']))
            elements.append(Spacer(1, 4))
        
        return elements


def generate_alert_report(alerts, capture_stats, detection_stats, alert_stats, time_range_hours=24):
    """
    Convenience function to generate alert report.
    
    Args:
        alerts: List of alert dictionaries
        capture_stats: Capture statistics
        detection_stats: Detection statistics
        alert_stats: Alert statistics
        time_range_hours: Time range in hours
        
    Returns:
        BytesIO buffer with PDF
    """
    generator = ReportGenerator()
    return generator.generate_alert_report(
        alerts, capture_stats, detection_stats, alert_stats, time_range_hours
    )
