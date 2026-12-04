const actionInFlightClass = "docker-action-in-flight";
const actionFailedClass = "docker-action-failed";
const actionFeedbackDuration = 2000;

function setRowFeedback(row, failed) {
    row.classList.remove(actionInFlightClass);
    row.classList.toggle(actionFailedClass, failed);

    if (!failed) {
        return;
    }

    setTimeout(() => {
        row.classList.remove(actionFailedClass);
    }, actionFeedbackDuration);
}

async function fetchRefreshedWidget(widgetElement, widgetID) {
    const response = await fetch(
        `${pageData.baseURL}/api/pages/${pageData.slug}/content/`
    );

    if (!response.ok) {
        throw new Error(`failed to refresh page content: ${response.status}`);
    }

    const html = await response.text();
    const refreshedDocument = new DOMParser().parseFromString(html, "text/html");
    return refreshedDocument.querySelector(`[data-widget-id="${widgetID}"]`);
}

function bindActionButtons(widgetElement) {
    const widgetID = widgetElement.dataset.widgetId;
    const rows = widgetElement.querySelectorAll("[data-docker-container-id]");

    for (const row of rows) {
        const actionContainer = row.querySelector("[data-docker-actions]");

        if (!actionContainer) {
            continue;
        }

        actionContainer.addEventListener("click", async (event) => {
            const button = event.target.closest("[data-docker-action]");

            if (!button || row.classList.contains(actionInFlightClass)) {
                return;
            }

            const action = button.dataset.dockerAction;
            const containerID = row.dataset.dockerContainerId;

            row.classList.add(actionInFlightClass);

            try {
                const response = await fetch(
                    `${pageData.baseURL}/api/widgets/${widgetID}/${action}`,
                    {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ id: containerID }),
                    }
                );

                if (!response.ok) {
                    let message = response.statusText;

                    try {
                        const errorBody = await response.json();
                        if (errorBody.error) {
                            message = errorBody.error;
                        }
                    } catch (_) {
                        // Non-JSON error body, keep the status text.
                    }

                    throw new Error(message);
                }

                // Replace only this widget with the server-rendered
                // version so the Docker daemon's authoritative state is
                // reflected without disturbing other widgets' JS state.
                const refreshedWidget = await fetchRefreshedWidget(widgetElement, widgetID);

                if (refreshedWidget === null) {
                    throw new Error("refreshed widget was not found in page content");
                }

                widgetElement.replaceWith(refreshedWidget);

                const { setupPopovers } = await import("./popover.js");
                setupPopovers();
                setupDockerContainerWidgets();
            } catch (error) {
                setRowFeedback(row, true);
                console.error("Docker container action failed:", error);
                alert(`Could not ${action} container: ${error.message}`);
            } finally {
                row.classList.remove(actionInFlightClass);
            }
        });
    }
}

export default function setupDockerContainerWidgets() {
    const widgets = document.querySelectorAll(".widget-type-docker-containers");

    for (const widget of widgets) {
        if (!widget.querySelector("[data-docker-actions]")) {
            continue;
        }

        bindActionButtons(widget);
    }
}
