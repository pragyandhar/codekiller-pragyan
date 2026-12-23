import React, { useEffect, useState } from "react";

// B12: Missing useEffect cleanup / AbortController (leak + stale state update on unmount)
export function UserProfile({ userId }: { userId: string }) {
  const [name, setName] = useState("");
  const [clicks, setClicks] = useState(0);

  useEffect(() => {
    fetch(`/api/users/${encodeURIComponent(userId)}`)
      .then((res) => res.json())
      .then((data) => setName(data.name));
    window.addEventListener("resize", () => setClicks(clicks + 1));
  }, [userId]);

  return <div>{name} ({clicks})</div>;
}
