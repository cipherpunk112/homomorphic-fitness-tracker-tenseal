export function setupLab({ request, message }) {
  document.querySelectorAll("[data-lab-case]").forEach(button => {
    button.addEventListener("click", async () => {
      const card = button.closest(".lab-card");
      const feedback = card.querySelector("[data-lab-error]");
      const status = card.querySelector("[data-lab-status]");
      const output = card.querySelector("[data-lab-results]");
      button.disabled = true;
      status.hidden = true;
      output.hidden = true;
      message(feedback, "Running the sample check…");
      try {
        const result = await request("/api/lab/" + button.dataset.labCase, { method: "POST" });
        card.querySelector("[data-before]").textContent = result.before;
        card.querySelector("[data-after]").textContent = result.after;
        card.querySelector("[data-summary]").textContent = result.summary;
        status.classList.toggle("error", !result.passed);
        status.textContent = result.passed ? "Check passed" : "Unexpected result";
        status.hidden = false;
        output.hidden = false;
        message(feedback);
      } catch (error) {
        message(feedback, error.message || "The sample check could not run.", true);
      } finally {
        button.disabled = false;
      }
    });
  });
}
