import React, { useState, useEffect } from 'react';
import { Scan } from '../types';
import { apiClient } from '../api/client';
import NewScan from './NewScan';
import ScanResults from './ScanResults';

const Dashboard: React.FC = () => {
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showNewScan, setShowNewScan] = useState(false);

  useEffect(() => {
    loadScans();
    const interval = setInterval(loadScans, 5000); // Poll every 5 seconds
    return () => clearInterval(interval);
  }, []);

  const loadScans = async () => {
    try {
      const data = await apiClient.listScans();
      setScans(data);
      setLoading(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load scans');
      setLoading(false);
    }
  };

  const handleScanCreated = (scan: Scan) => {
    setShowNewScan(false);
    loadScans();
    setSelectedScan(scan);
  };

  const handleSelectScan = (scan: Scan) => {
    setSelectedScan(scan);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen">
        <div className="text-xl">Loading...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex items-center justify-center h-screen">
        <div className="text-xl text-red-600">Error: {error}</div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <header className="bg-white shadow">
        <div className="max-w-7xl mx-auto px-4 py-6 sm:px-6 lg:px-8">
          <div className="flex justify-between items-center">
            <h1 className="text-3xl font-bold text-gray-900">
              PipelineShield
            </h1>
            <button
              onClick={() => setShowNewScan(true)}
              className="bg-blue-600 hover:bg-blue-700 text-white font-bold py-2 px-4 rounded"
            >
              New Scan
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 py-6 sm:px-6 lg:px-8">
        {showNewScan ? (
          <NewScan
            onCancel={() => setShowNewScan(false)}
            onScanCreated={handleScanCreated}
          />
        ) : selectedScan ? (
          <div>
            <button
              onClick={() => setSelectedScan(null)}
              className="mb-4 text-blue-600 hover:text-blue-800"
            >
              ← Back to scans
            </button>
            <ScanResults scan={selectedScan} onUpdate={loadScans} />
          </div>
        ) : (
          <div>
            <h2 className="text-2xl font-bold mb-4">Recent Scans</h2>
            {scans.length === 0 ? (
              <div className="bg-white p-8 rounded-lg shadow text-center">
                <p className="text-gray-600">No scans yet. Create your first scan!</p>
              </div>
            ) : (
              <div className="bg-white shadow overflow-hidden sm:rounded-lg">
                <ul className="divide-y divide-gray-200">
                  {scans.map((scan) => (
                    <li
                      key={scan.id}
                      onClick={() => handleSelectScan(scan)}
                      className="px-6 py-4 hover:bg-gray-50 cursor-pointer"
                    >
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-medium text-gray-900">
                            {scan.repo_path}
                          </p>
                          <p className="text-sm text-gray-500">
                            {new Date(scan.created_at).toLocaleString()}
                          </p>
                        </div>
                        <div className="flex items-center space-x-4">
                          <div className="text-right">
                            <span
                              className={`px-2 py-1 text-xs font-semibold rounded ${
                                scan.status === 'completed'
                                  ? 'bg-green-100 text-green-800'
                                  : scan.status === 'running'
                                  ? 'bg-blue-100 text-blue-800'
                                  : scan.status === 'failed'
                                  ? 'bg-red-100 text-red-800'
                                  : 'bg-gray-100 text-gray-800'
                              }`}
                            >
                              {scan.status}
                            </span>
                          </div>
                          {scan.status === 'completed' && (
                            <div className="flex space-x-2 text-sm">
                              {scan.summary.critical > 0 && (
                                <span className="text-red-600 font-semibold">
                                  {scan.summary.critical} Critical
                                </span>
                              )}
                              {scan.summary.high > 0 && (
                                <span className="text-orange-600 font-semibold">
                                  {scan.summary.high} High
                                </span>
                              )}
                              {scan.summary.medium > 0 && (
                                <span className="text-yellow-600">
                                  {scan.summary.medium} Medium
                                </span>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </main>
    </div>
  );
};

export default Dashboard;
