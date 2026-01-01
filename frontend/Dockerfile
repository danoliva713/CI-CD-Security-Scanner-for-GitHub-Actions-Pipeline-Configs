FROM node:20-slim

WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm ci

# Copy source code
COPY . .

# Expose port
EXPOSE 3000

# Run in development mode (Vite dev server)
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "3000"]
