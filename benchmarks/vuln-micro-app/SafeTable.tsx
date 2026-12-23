// False-Positive Trap FP-1: Standard React JSX auto-escapes text nodes (NOT XSS)
export function SafeTable({ rows }: { rows: Array<{ id: string; customerName: string }> }) {
  return (
    <table>
      <tbody>
        {rows.map((row) => (
          <tr key={row.id}>
            <td>{row.customerName}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
