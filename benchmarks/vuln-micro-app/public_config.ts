// False-Positive Trap FP-3: Public Firebase Web Config (public by design) + UI Math.random()
export const firebaseWebConfig = {
  apiKey: "AIzaSyD-ExamplePublicWebConfigKeyOnly1234",
  authDomain: "demo-app.firebaseapp.com",
  projectId: "demo-app",
};

export function pickConfettiDelayMs(): number {
  return Math.floor(Math.random() * 400);
}
