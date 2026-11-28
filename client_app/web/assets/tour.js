const dashboardStops = [
  ["#step-entry", "Log daily steps", "Enter a date and a count. Use your encryption passphrase to encrypt and sign the upload."],
  ["#cipher-preview", "Inspect the ciphertext", "After logging a count, this card shows a short excerpt and the size of the full ciphertext."],
  ["#server-storage", "See what the server stores", "The Cloud Server has ciphertexts and metadata. The secret key bundle is held by the trusted Client App."],
  ["#weekly-panel", "Get the week's encrypted total", "Choose a week and request the sum. This calculation runs on ciphertext in the Cloud Server."],
  ["#encrypted-sum", "Inspect the encrypted sum", "This shows the actual encrypted result. A week spanning a key rotation can have multiple encrypted subtotals."],
  ["#decrypt-trace", "Unlock the total and average", "Enter your passphrase and choose Decrypt total. The Client App computes the mean over logged days."],
  ["#lab-nav", "Try the Attack Lab", "Run the sample checks to see what each security control changes."],
];

const labStops = [
  ["#lab-database", "Start with database inspection", "Run a check to see a plaintext fixture beside a sample encrypted row."],
  ["#lab-signature", "Check a signature", "Compare how a matching and a mismatched sample ciphertext are handled."],
  ["#lab-timing", "Compare compute time", "Run the timing check to measure plaintext and ciphertext addition over the same sample week."],
];

export function setupTour() {
  const button = document.getElementById("tour-button");
  const steps = document.body.dataset.page === "dashboard" ? dashboardStops : labStops;
  const seenKey = "stride-tour-v1";

  function start() {
    const driver = window.driver?.js?.driver;
    if (!driver) return;
    const tour = driver({
      showProgress: true,
      allowClose: true,
      disableActiveInteraction: true,
      smoothScroll: !window.matchMedia("(prefers-reduced-motion: reduce)").matches,
      popoverClass: "stride-popover",
      steps: steps.map(([element, title, description]) => ({ element, popover: { title, description } })),
      onDestroyed: () => button.focus({ preventScroll: true }),
    });
    tour.drive();
    if (document.body.dataset.page === "dashboard") {
      try { localStorage.setItem(seenKey, "true"); } catch { /* Storage is optional. */ }
    }
  }

  button.addEventListener("click", start);
  return () => {
    try {
      if (localStorage.getItem(seenKey)) return;
    } catch { /* The walkthrough can run in private browsing. */ }
    start();
  };
}
