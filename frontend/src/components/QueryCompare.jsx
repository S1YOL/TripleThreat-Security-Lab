export default function QueryCompare({ vulnerable, parameterized, injection }) {
  return (
    <div className="query-compare">
      <div className="query-panel vuln-panel">
        <h4 className="query-panel-title vuln-title">Vulnerable Query</h4>
        <pre className="query-code">
          {vulnerable
            ? highlightInjection(vulnerable, injection)
            : <span className="text-muted">Run a query to see...</span>
          }
        </pre>
      </div>
      <div className="query-panel safe-panel">
        <h4 className="query-panel-title safe-title">Parameterized Query</h4>
        <pre className="query-code">
          {parameterized || <span className="text-muted">Run a query to see...</span>}
        </pre>
      </div>
    </div>
  );
}

function highlightInjection(query, injection) {
  if (!injection || !query.includes(injection)) return query;
  const parts = query.split(injection);
  return (
    <>
      {parts[0]}
      <span className="injection-highlight">{injection}</span>
      {parts.slice(1).join(injection)}
    </>
  );
}
