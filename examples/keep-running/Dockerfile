FROM node:22-slim
RUN npm install --global @headlessoracle/chirindo@0.8.0
# The user that writes the log in the agent's container needs the same number.
USER 1000:1000
ENTRYPOINT ["chirindo", "witness"]
CMD ["/logs/agent.log", "--follow"]
