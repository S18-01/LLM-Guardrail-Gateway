FROM python:3.12-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY guardrail ./guardrail
COPY policy.example.yaml ./policy.yaml
RUN useradd -r -u 10001 gw && mkdir -p logs && chown -R gw /srv
USER gw
ENV GUARDRAIL_POLICY=/srv/policy.yaml
EXPOSE 8088
CMD ["gunicorn", "-b", "0.0.0.0:8088", "-w", "2", "--timeout", "90", "guardrail.server:create_app()"]
