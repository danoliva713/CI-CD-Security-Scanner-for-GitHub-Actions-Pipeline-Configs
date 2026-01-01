import React, { useState, useEffect } from 'react';
import { Scan, Finding, Severity } from '../types';
import { apiClient } from '../api/client';
import FindingDetail from './FindingDetail';
import ExportButtons from './ExportButtons';

interface ScanResultsProps {
  scan: Scan;
  onUpdate: () => void;
}

const ScanResults: React.FC<ScanResultsProps> = ({ scan, onUpdate }) => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    loadFindings();
    if (scan.status === 'running') {
      const interval = setInterval(() => {
        onUpdate();
        loadFindings();
      }, 3000);
      return () => clearInterval(interval);
    }
  }, [scan.id, scan.status, severityFilter]);

  const loadFindings = async () => {
    try {
      const filters = severityFilter !== 'all' ? { severity: severityFilter } : undefined;
      const data = await apiClient.getFindings(scan.id, filters);
      setFindings(data);
      setLoading(false);
    } catch (err) {
      console.error('Failed to load findings:', err);
      setLoading(false);
    }
  };

  const getSeverityColor = (severity: Severity): string => {
    const colors = {
      critical: 'bg-red-100 text-red-800 border-red-300',
      high: 'bg-orange-100 text-orange-800 border-orange-300',
      medium: 'bg-yellow-100 text-yellow-800 border-yellow-300',
      low: 'bg-blue-100 text-blue-800 border-blue-300',
      info: 'bg-gray-100 text-gray-800 border-gray-300',
    };
    return colors[severity];
  };

  const getSeverityBadgeColor = (severity: Severity): string => {
    const colors = {
      critical: 'bg-red-600 text-white',
      high: 'bg-orange-600 text-white',
      medium: 'bg-yellow-600 text-white',
      low: 'bg-blue-600 text-white',
      info: 'bg-gray-600 text-white',
    };
    return colors[severity];
  };

  return (
    <div>
      <div className="bg-white shadow sm:rounded-lg mb-6">
        <div className="px-4 py-5 sm:p-6">
          <h3 className="text-lg font-medium leading-6 text-gray-900 mb-4">
            Scan Results: {scan.repo_path}
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-5 gap-4 mb-4">
            <div className="bg-red-50 border border-red-200 rounded-lg p-4">
              <div className="text-2xl font-bold text-red-900">
                {scan.summary.critical}
              </div>
              <div className="text-sm text-red-700">Critical</div>
            </div>
            <div className="bg-orange-50 border border-orange-200 rounded-lg p-4">
              <div className="text-2xl font-bold text-orange-900">
                {scan.summary.high}
              </div>
              <div className="text-sm text-orange-700">High</div>
            </div>
            <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4">
              <div className="text-2xl font-bold text-yellow-900">
                {scan.summary.medium}
              </div>
              <div className="text-sm text-yellow-700">Medium</div>
            </div>
            <div className="bg-blue-50 border border-blue-200 rounded-lg p-4">
              <div className="text-2xl font-bold text-blue-900">
                {scan.summary.low}
              </div>
              <div className="text-sm text-blue-700">Low</div>
            </div>
            <div className="bg-gray-50 border border-gray-200 rounded-lg p-4">
              <div className="text-2xl font-bold text-gray-900">
                {scan.summary.info}
              </div>
              <div className="text-sm text-gray-700">Info</div>
            </div>
          </div>

          <div className="flex justify-between items-center">
            <div className="text-sm text-gray-600">
              Files scanned: {scan.files_scanned} | Status:{' '}
              <span
                className={`font-semibold ${
                  scan.status === 'completed'
                    ? 'text-green-600'
                    : scan.status === 'running'
                    ? 'text-blue-600'
                    : 'text-red-600'
                }`}
              >
                {scan.status}
              </span>
            </div>
            <ExportButtons scanId={scan.id} />
          </div>
        </div>
      </div>

      {selectedFinding ? (
        <div>
          <button
            onClick={() => setSelectedFinding(null)}
            className="mb-4 text-blue-600 hover:text-blue-800"
          >
            ← Back to findings
          </button>
          <FindingDetail finding={selectedFinding} />
        </div>
      ) : (
        <div className="bg-white shadow sm:rounded-lg">
          <div className="px-4 py-5 sm:p-6">
            <div className="flex justify-between items-center mb-4">
              <h4 className="text-lg font-medium text-gray-900">Findings</h4>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                className="rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>

            {loading ? (
              <div className="text-center py-8">Loading findings...</div>
            ) : findings.length === 0 ? (
              <div className="text-center py-8 text-gray-600">
                No findings found. This scan is clean!
              </div>
            ) : (
              <div className="space-y-3">
                {findings.map((finding) => (
                  <div
                    key={finding.id}
                    onClick={() => setSelectedFinding(finding)}
                    className={`p-4 rounded-lg border-2 cursor-pointer hover:shadow-md transition ${getSeverityColor(
                      finding.severity
                    )}`}
                  >
                    <div className="flex justify-between items-start mb-2">
                      <div className="flex-1">
                        <div className="flex items-center space-x-2 mb-1">
                          <span
                            className={`px-2 py-1 text-xs font-bold rounded uppercase ${getSeverityBadgeColor(
                              finding.severity
                            )}`}
                          >
                            {finding.severity}
                          </span>
                          <span className="text-xs font-mono text-gray-600">
                            {finding.rule_id}
                          </span>
                        </div>
                        <h5 className="font-semibold text-gray-900">
                          {finding.rule_title}
                        </h5>
                        <p className="text-sm text-gray-700 mt-1">
                          {finding.description}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center text-xs text-gray-600 space-x-4">
                      <span className="font-mono">{finding.file_path}</span>
                      {finding.line_number && (
                        <span>Line {finding.line_number}</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default ScanResults;
