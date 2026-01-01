import React from 'react';
import { Finding, Severity } from '../types';

interface FindingDetailProps {
  finding: Finding;
}

const FindingDetail: React.FC<FindingDetailProps> = ({ finding }) => {
  const getSeverityColor = (severity: Severity): string => {
    const colors = {
      critical: 'bg-red-600',
      high: 'bg-orange-600',
      medium: 'bg-yellow-600',
      low: 'bg-blue-600',
      info: 'bg-gray-600',
    };
    return colors[severity];
  };

  return (
    <div className="bg-white shadow sm:rounded-lg">
      <div className="px-4 py-5 sm:p-6">
        <div className="mb-6">
          <div className="flex items-center space-x-3 mb-2">
            <span
              className={`px-3 py-1 text-sm font-bold rounded uppercase text-white ${getSeverityColor(
                finding.severity
              )}`}
            >
              {finding.severity}
            </span>
            <span className="text-sm font-mono text-gray-600">
              {finding.rule_id}
            </span>
          </div>
          <h3 className="text-2xl font-bold text-gray-900">
            {finding.rule_title}
          </h3>
        </div>

        <div className="space-y-6">
          <div>
            <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
              Location
            </h4>
            <div className="bg-gray-50 rounded p-3">
              <p className="font-mono text-sm text-gray-900">
                {finding.file_path}
                {finding.line_number && ` (Line ${finding.line_number})`}
              </p>
            </div>
          </div>

          <div>
            <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
              Description
            </h4>
            <p className="text-gray-900">{finding.description}</p>
          </div>

          {finding.why_matters && (
            <div>
              <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
                Why This Matters
              </h4>
              <div className="bg-yellow-50 border-l-4 border-yellow-400 p-4">
                <p className="text-gray-900 whitespace-pre-wrap">
                  {finding.why_matters}
                </p>
              </div>
            </div>
          )}

          {finding.code_excerpt && (
            <div>
              <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
                Code Excerpt
              </h4>
              <pre className="bg-gray-900 text-gray-100 p-4 rounded overflow-x-auto text-sm">
                <code>{finding.code_excerpt}</code>
              </pre>
            </div>
          )}

          {finding.how_to_fix && (
            <div>
              <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
                How to Fix
              </h4>
              <div className="bg-green-50 border-l-4 border-green-400 p-4">
                <pre className="text-gray-900 whitespace-pre-wrap font-sans">
                  {finding.how_to_fix}
                </pre>
              </div>
            </div>
          )}

          {finding.references && (
            <div>
              <h4 className="text-sm font-semibold text-gray-700 uppercase mb-2">
                References
              </h4>
              <ul className="list-disc list-inside space-y-1">
                {finding.references.split(',').map((ref, index) => (
                  <li key={index}>
                    <a
                      href={ref.trim()}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-blue-600 hover:text-blue-800 underline"
                    >
                      {ref.trim()}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default FindingDetail;
