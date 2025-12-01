"""
Timeline Generator Module
Creates interactive HTML timeline visualization
"""

import json
from typing import List, Dict, Any
from datetime import datetime
import plotly.graph_objects as go
from plotly.subplots import make_subplots


class TimelineGenerator:
    def __init__(self):
        self.color_map = {
            'high': '#e74c3c',      # Red
            'medium': '#f39c12',    # Orange
            'low': '#3498db',       # Blue
            'info': '#95a5a6',      # Gray
        }
    
    def generate(self, events: List[Dict[str, Any]], output_path: str):
        """
        Generate interactive timeline HTML
        """
        if not events:
            raise ValueError("No events to visualize")
        
        # Create figure with subplots
        fig = make_subplots(
            rows=2, cols=1,
            subplot_titles=('Event Timeline', 'Threat Score Over Time'),
            row_heights=[0.7, 0.3],
            vertical_spacing=0.12,
            specs=[[{"type": "scatter"}], [{"type": "scatter"}]]
        )
        
        # Prepare data
        timestamps = [e['timestamp'] for e in events]
        threat_scores = [e.get('threat_score', 0) for e in events]
        colors = [self._get_threat_color(score) for score in threat_scores]
        
        # Create hover text
        hover_texts = []
        for event in events:
            text_lines = [
                f"<b>Time:</b> {event['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}",
                f"<b>Source:</b> {event.get('source', 'Unknown')}",
                f"<b>Threat Score:</b> {event.get('threat_score', 0)}",
            ]
            
            if event.get('threat_indicators'):
                text_lines.append(f"<b>Threats:</b> {', '.join(event['threat_indicators'][:3])}")
            
            if event.get('event_id'):
                text_lines.append(f"<b>Event ID:</b> {event['event_id']}")
            
            if event.get('message'):
                msg = event['message'][:100] + '...' if len(event['message']) > 100 else event['message']
                text_lines.append(f"<b>Message:</b> {msg}")
            
            hover_texts.append('<br>'.join(text_lines))
        
        # Add main timeline scatter plot
        fig.add_trace(
            go.Scatter(
                x=timestamps,
                y=threat_scores,
                mode='markers',
                marker=dict(
                    size=8,
                    color=colors,
                    line=dict(width=1, color='white'),
                    opacity=0.8
                ),
                text=hover_texts,
                hovertemplate='%{text}<extra></extra>',
                name='Events'
            ),
            row=1, col=1
        )
        
        # Add threat score line chart
        fig.add_trace(
            go.Scatter(
                x=timestamps,
                y=threat_scores,
                mode='lines+markers',
                line=dict(color='#e74c3c', width=2),
                marker=dict(size=4),
                name='Threat Score',
                hovertemplate='<b>Time:</b> %{x}<br><b>Score:</b> %{y}<extra></extra>'
            ),
            row=2, col=1
        )
        
        # Update layout
        fig.update_layout(
            title={
                'text': 'ThreatTrail - Incident Timeline Analysis',
                'font': {'size': 24, 'color': '#2c3e50'}
            },
            showlegend=True,
            hovermode='closest',
            plot_bgcolor='#ecf0f1',
            paper_bgcolor='white',
            font=dict(family='Arial, sans-serif', size=12),
            height=800
        )
        
        # Update axes
        fig.update_xaxes(
            title_text="Timeline",
            showgrid=True,
            gridcolor='white',
            row=1, col=1
        )
        fig.update_yaxes(
            title_text="Threat Score",
            showgrid=True,
            gridcolor='white',
            row=1, col=1
        )
        
        fig.update_xaxes(
            title_text="Timeline",
            showgrid=True,
            gridcolor='white',
            row=2, col=1
        )
        fig.update_yaxes(
            title_text="Score",
            showgrid=True,
            gridcolor='white',
            row=2, col=1
        )
        
        # Add annotations for high-threat events
        high_threat_events = [e for e in events if e.get('threat_score', 0) >= 70]
        for event in high_threat_events[:5]:  # Limit to top 5
            fig.add_annotation(
                x=event['timestamp'],
                y=event.get('threat_score', 0),
                text=f"⚠️ {event.get('threat_indicators', ['Alert'])[0] if event.get('threat_indicators') else 'High Threat'}",
                showarrow=True,
                arrowhead=2,
                arrowsize=1,
                arrowwidth=2,
                arrowcolor='#e74c3c',
                bgcolor='#ffffcc',
                bordercolor='#e74c3c',
                borderwidth=2,
                row=1, col=1
            )
        
        # Save to HTML
        fig.write_html(
            output_path,
            config={'displayModeBar': True, 'displaylogo': False}
        )
    
    def _get_threat_color(self, score: int) -> str:
        """Get color based on threat score"""
        if score >= 70:
            return self.color_map['high']
        elif score >= 40:
            return self.color_map['medium']
        elif score > 0:
            return self.color_map['low']
        else:
            return self.color_map['info']
