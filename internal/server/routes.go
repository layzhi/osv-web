package server

import (
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func (s *Server) RegisterRoutes() http.Handler {
	r := gin.Default()

	// Global middleware
	r.Use(SecurityHeadersMiddleware())
	r.Use(RequestIDMiddleware())

	// Determine frontend URL from env
	vitePort := os.Getenv("VITE_PORT")
	if vitePort == "" {
		vitePort = "5173"
	}
	frontendOrigin := fmt.Sprintf("http://localhost:%s", vitePort)

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{frontendOrigin, "http://localhost:3000"}, // Frontend URLs
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"},
		AllowHeaders:     []string{"Accept", "Authorization", "Content-Type", "X-Request-ID"},
		ExposeHeaders:    []string{"X-Request-ID"},
		AllowCredentials: true, // Enable cookies/auth
	}))

	r.GET("/", s.HelloWorldHandler)

	r.GET("/health", s.healthHandler)

	// Scanner API v1
	api := r.Group("/api/v1")
	{
		// Scan endpoints with rate limiting and timeout
		scan := api.Group("/scan")
		scan.Use(RateLimitMiddleware(10, 1*time.Minute)) // 10 scans per minute per IP
		{
			scan.POST("/source", s.scanSourceHandler)
			scan.POST("/container", s.scanContainerHandler)
			scan.POST("/license", s.scanLicenseHandler)
		}

		// Vulnerability lookup with higher rate limit
		vulnGroup := api.Group("/vulnerability")
		vulnGroup.Use(RateLimitMiddleware(60, 1*time.Minute)) // 60 lookups per minute
		{
			vulnGroup.GET("/:id", s.getVulnerabilityHandler)
		}
	}

	return r
}

func (s *Server) HelloWorldHandler(c *gin.Context) {
	resp := make(map[string]string)
	resp["message"] = "Hello World"

	c.JSON(http.StatusOK, resp)
}

func (s *Server) healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, s.db.Health())
}

