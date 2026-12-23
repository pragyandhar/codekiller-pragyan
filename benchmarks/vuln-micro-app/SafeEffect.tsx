import React, { useEffect, useState } from "react";

// FP-5 SAFE TRAP: Proper useEffect cleanup via AbortController & functional updater
export function SafeEffect({ userId }: { userId: string }) {
  const [name, setName] = useState("");
  const [clicks, setClicks] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    fetch(`/api/users/${encodeURIComponent(userId)}`, { signal: controller.signal })
      .then((res) => res.json())
      .then((data) => setName(data.name))
      .catch((err) => {
        if (err?.name !== "AbortError") {
          console.error(err);
        }
      });
    const onResize = () => setClicks((prev) => prev + 1);
    window.addEventListener("resize", onResize);
    return () => {
      controller.abort();
      window.removeEventListener("resize", onResize);
    };
  }, [userId]);

  return <div>{name} ({clicks})</div>;
}
