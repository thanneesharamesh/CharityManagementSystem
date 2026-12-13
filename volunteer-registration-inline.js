
    (() => {
      const form = document.getElementById("volunteer-wizard-form");
      if (!form) return;

      const steps = Array.from(form.querySelectorAll("[data-volunteer-step]"));
      const indicators = Array.from(document.querySelectorAll("[data-volunteer-step-indicator]"));
      const previousButton = document.getElementById("volunteer-previous");
      const nextButton = document.getElementById("volunteer-next");
      const finishButton = document.getElementById("volunteer-finish");
      const caption = document.getElementById("volunteer-step-caption");
      const dateInput = document.getElementById("registration-date");
      const skillsInput = document.getElementById("skills");
      let currentStep = 0;

      const todayAsLocalDate = () => {
        const today = new Date();
        const year = today.getFullYear();
        const month = String(today.getMonth() + 1).padStart(2, "0");
        const day = String(today.getDate()).padStart(2, "0");
        return `${year}-${month}-${day}`;
      };

      if (!dateInput.value) {
        dateInput.value = todayAsLocalDate();
      }
      dateInput.max = todayAsLocalDate();

      const selectedAvailability = () =>
        form.querySelector('input[name="availability"]:checked')?.value || "";

      const updateReview = () => {
        document.getElementById("review-volunteer-availability").textContent =
          selectedAvailability();
        document.getElementById("review-volunteer-skills").textContent =
          skillsInput.value.trim();
        document.getElementById("review-volunteer-date").textContent =
          dateInput.value;
      };

      const showStep = (stepIndex) => {
        currentStep = stepIndex;
        steps.forEach((step, index) => {
          step.hidden = index !== currentStep;
        });
        indicators.forEach((indicator, index) => {
          indicator.classList.toggle("is-current", index === currentStep);
          indicator.classList.toggle("is-complete", index < currentStep);
          if (index === currentStep) {
            indicator.setAttribute("aria-current", "step");
          } else {
            indicator.removeAttribute("aria-current");
          }
        });
        caption.textContent = `Step ${currentStep + 1} of ${steps.length}`;
        previousButton.hidden = currentStep === 0;
        nextButton.hidden = currentStep === steps.length - 1;
        finishButton.hidden = currentStep !== steps.length - 1;
        if (currentStep === steps.length - 1) {
          updateReview();
        }
        steps[currentStep].querySelector(".donation-step-title").focus();
      };

      const validateCurrentStep = () => {
        const invalidField = steps[currentStep].querySelector(":invalid");
        if (invalidField) {
          invalidField.reportValidity();
          return false;
        }
        return true;
      };

      const validateForm = () => {
        const invalidField = form.querySelector(":invalid");
        if (invalidField) {
          invalidField.reportValidity();
          return false;
        }
        return true;
      };

      nextButton.addEventListener("click", () => {
        if (validateCurrentStep()) showStep(currentStep + 1);
      });

      previousButton.addEventListener("click", () => {
        showStep(currentStep - 1);
      });

      form.addEventListener("submit", (event) => {
        if (!validateForm()) event.preventDefault();
      });

      showStep(0);
    })();

    function filterRows(input, cls) {
      document.querySelectorAll("." + cls).forEach(row =>
        row.hidden = !row.textContent.toLowerCase()
          .includes(input.value.toLowerCase())
      );
    }

  